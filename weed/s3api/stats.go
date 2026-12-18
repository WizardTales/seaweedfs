package s3api

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/seaweedfs/seaweedfs/weed/operation"

	"github.com/seaweedfs/seaweedfs/weed/util/version"

	"github.com/seaweedfs/seaweedfs/weed/glog"
	"github.com/seaweedfs/seaweedfs/weed/s3api/s3_constants"
	"github.com/seaweedfs/seaweedfs/weed/s3api/s3bucket"
	"github.com/seaweedfs/seaweedfs/weed/s3api/s3err"
	stats_collect "github.com/seaweedfs/seaweedfs/weed/stats"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func (s3a *S3ApiServer) track(f http.HandlerFunc, action string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		inFlightGauge := stats_collect.S3InFlightRequestsGauge.WithLabelValues(action)
		inFlightGauge.Inc()
		defer inFlightGauge.Dec()

		bucket, _ := s3_constants.GetBucketAndObject(r)
		label := &bucketLabel{bucket: bucket, exists: s3a.bucketKnownToExist}
		r = r.WithContext(context.WithValue(r.Context(), bucketLabelKey{}, label))
		w.Header().Set("Server", "SeaweedFS "+version.VERSION)
		recorder := stats_collect.NewStatusResponseWriter(w)
		// Attach an audit-tracking flag to the request so handlers that call
		// PostLog directly mark it; we emit a fallback entry afterward for
		// handlers (e.g. successful GET/HEAD object) that don't.
		r = s3err.EnsureAuditTracking(r)
		// Attach a mutable identity holder before authentication so the fallback
		// entry can report the requester even though auth records it on a
		// request copy this middleware never sees.
		r = s3_constants.EnsureIdentityHolder(r)
		r = timeBodyReads(r)
		start := time.Now()
		f(recorder, r)
		elapsed := time.Since(start)
		observeBodyRead(r)
		if glog.V(2) {
			requester := s3_constants.GetIdentityNameFromContext(r)
			if requester == "" {
				requester = "-"
			}
			// %q keeps requester- and key-supplied bytes (e.g. newlines) on one line
			glog.Infof("%q %s %q %d %s", requester, r.Method, r.URL.Path, recorder.Status, elapsed)
		}
		// Denied requests stay unlabelled, without looking the bucket up.
		bucket = ""
		if recorder.Status != http.StatusForbidden {
			bucket = label.get()
		}
		stats_collect.S3RequestHistogram.WithLabelValues(action, bucket).Observe(elapsed.Seconds())
		stats_collect.S3RequestCounter.WithLabelValues(action, strconv.Itoa(recorder.Status), bucket).Inc()
		recordBucketActive(bucket)
		if !s3err.AuditAlreadyLogged(r) {
			s3err.PostLog(r, recorder.Status, s3err.ErrNone)
		}
	}
}

// bucketLabelKey carries the request's *bucketLabel from track to the
// handlers, which record traffic and time-to-first-byte under the same label.
type bucketLabelKey struct{}

// bucketLabel is the bucket label of one request's metrics. Every name in a
// request path would otherwise become a series of its own: scanners probing
// /login, /api or /_next would each add per-bucket series, and counters are
// never dropped. The label is therefore the bucket only once the gateway
// knows the bucket exists, and empty otherwise.
type bucketLabel struct {
	bucket string
	exists func(bucket string) bool
	once   sync.Once
	label  string
}

func (b *bucketLabel) get() string {
	b.once.Do(func() {
		if b.bucket != "" && b.exists != nil && b.exists(b.bucket) {
			b.label = b.bucket
		}
	})
	return b.label
}

// metricsBucket returns the bucket label for r's metrics; a request that did
// not come through track has none.
func metricsBucket(r *http.Request) string {
	if label, ok := r.Context().Value(bucketLabelKey{}).(*bucketLabel); ok {
		return label.get()
	}
	return ""
}

// bucketKnownToExist reports whether bucket exists, through the bucket config
// cache: a cached bucket costs no lookup, a name that cannot be a bucket is
// never looked up, and any other name is looked up once and then answered from
// the positive or negative cache.
func (s3a *S3ApiServer) bucketKnownToExist(bucket string) bool {
	if bucket == "" || s3a.bucketConfigCache == nil {
		return false
	}
	if _, found := s3a.bucketConfigCache.Get(bucket); found {
		return true
	}
	if !isASCIIBucketName(bucket) || s3bucket.VerifyS3BucketName(bucket) != nil {
		return false
	}
	_, errCode := s3a.getBucketConfig(bucket)
	return errCode == s3err.ErrNone
}

func recordBucketActive(bucket string) {
	if bucket != "" {
		stats_collect.RecordBucketActiveTime(bucket)
	}
}

func TimeToFirstByte(action string, start time.Time, r *http.Request) {
	bucket := metricsBucket(r)
	stats_collect.S3TimeToFirstByteHistogram.WithLabelValues(action, bucket).Observe(float64(time.Since(start).Milliseconds()))
	recordBucketActive(bucket)
}

func BucketTrafficReceived(bytesReceived int64, r *http.Request) {
	bucket := metricsBucket(r)
	recordBucketActive(bucket)
	stats_collect.S3BucketTrafficReceivedBytesCounter.WithLabelValues(bucket).Add(float64(bytesReceived))
}

func BucketTrafficSent(bytesTransferred int64, r *http.Request) {
	bucket := metricsBucket(r)
	recordBucketActive(bucket)
	stats_collect.S3BucketTrafficSentBytesCounter.WithLabelValues(bucket).Add(float64(bytesTransferred))
}

const (
	readAbortedClientCanceled   = "client_canceled"
	readAbortedDeadlineExceeded = "deadline_exceeded"
	readAbortedReadError        = "read_error"
)

func readAbortedCause(ctx context.Context, err error) string {
	switch {
	case ctx.Err() == context.Canceled:
		return readAbortedClientCanceled
	case errors.Is(err, context.DeadlineExceeded), status.Code(err) == codes.DeadlineExceeded:
		return readAbortedDeadlineExceeded
	default:
		return readAbortedReadError
	}
}

// BucketReadAborted counts a read whose status line was already sent, so the
// request counter records it as a success.
func BucketReadAborted(err error, r *http.Request) {
	stats_collect.S3ReadAbortedCounter.WithLabelValues(metricsBucket(r), readAbortedCause(r.Context(), err)).Inc()
}

// putStages times one object write's stages for S3PutStageHistogram.
type putStages struct {
	r          *http.Request
	operation  string
	readDuring time.Duration
	assign     atomic.Int64
	uploading  time.Duration
	uploaded   time.Time
}

func newPutStages(r *http.Request) *putStages {
	op := "PutObject"
	if isMultipartPartRequest(r) {
		op = "UploadPart"
	}
	return &putStages{r: r, operation: op}
}

// upload runs UploadReaderInChunks, timing volume assigns and the body reads it waits on.
func (p *putStages) upload(ctx context.Context, reader io.Reader, opt *operation.ChunkedUploadOption) (*operation.ChunkedUploadResult, error) {
	if assign := opt.AssignFunc; assign != nil {
		opt.AssignFunc = func(ctx context.Context, count int, expectedDataSize uint64) (*operation.VolumeAssignRequest, *operation.AssignResult, error) {
			start := time.Now()
			defer func() { p.assign.Add(int64(time.Since(start))) }()
			return assign(ctx, count, expectedDataSize)
		}
	}
	readBefore := bodyReadTime(p.r)
	start := time.Now()
	result, err := operation.UploadReaderInChunks(ctx, reader, opt)
	p.uploading += time.Since(start)
	p.readDuring += bodyReadTime(p.r) - readBefore
	if err == nil {
		p.uploaded = time.Now()
	}
	return result, err
}

// record observes the stages reached, metadata only after a successful upload,
// and leaves body_read to track so it covers every write of the request.
func (p *putStages) record() {
	if p.uploading == 0 {
		return
	}
	if reads, ok := p.r.Context().Value(bodyReadTimeKey{}).(*bodyReads); ok {
		reads.operation.CompareAndSwap(nil, &p.operation)
	}
	observe := func(stage string, d time.Duration) {
		stats_collect.S3PutStageHistogram.WithLabelValues(p.operation, stage).Observe(d.Seconds())
	}
	observe("assign", time.Duration(p.assign.Load()))
	observe("storage", max(p.uploading-p.readDuring, 0))
	if !p.uploaded.IsZero() {
		observe("metadata", time.Since(p.uploaded))
	}
}

type bodyReadTimeKey struct{}

type bodyReads struct {
	elapsed   atomic.Int64
	operation atomic.Pointer[string]
}

// timeBodyReads makes r count the time its body reads block, for bodyReadTime.
func timeBodyReads(r *http.Request) *http.Request {
	reads := new(bodyReads)
	r = r.WithContext(context.WithValue(r.Context(), bodyReadTimeKey{}, reads))
	if r.Body != nil && r.Body != http.NoBody {
		r.Body = &timedBody{ReadCloser: r.Body, reads: reads}
	}
	return r
}

func bodyReadTime(r *http.Request) time.Duration {
	if reads, ok := r.Context().Value(bodyReadTimeKey{}).(*bodyReads); ok {
		return time.Duration(reads.elapsed.Load())
	}
	return 0
}

// observeBodyRead observes body_read once for a request that reached an upload.
func observeBodyRead(r *http.Request) {
	reads, ok := r.Context().Value(bodyReadTimeKey{}).(*bodyReads)
	if !ok {
		return
	}
	if op := reads.operation.Load(); op != nil {
		stats_collect.S3PutStageHistogram.WithLabelValues(*op, "body_read").Observe(time.Duration(reads.elapsed.Load()).Seconds())
	}
}

type timedBody struct {
	io.ReadCloser
	reads *bodyReads
}

func (t *timedBody) Read(b []byte) (int, error) {
	start := time.Now()
	n, err := t.ReadCloser.Read(b)
	t.reads.elapsed.Add(int64(time.Since(start)))
	return n, err
}
