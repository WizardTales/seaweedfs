package s3api

import (
	"context"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/mux"
	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
	"github.com/seaweedfs/seaweedfs/weed/pb/filer_pb"
	stats_collect "github.com/seaweedfs/seaweedfs/weed/stats"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// lookupCountingFiler answers every bucket lookup with entry (nil: not
// found) and counts the lookups.
type lookupCountingFiler struct {
	filer_pb.UnimplementedSeaweedFilerServer
	entry   *filer_pb.Entry
	lookups int
}

func (f *lookupCountingFiler) LookupDirectoryEntry(ctx context.Context, req *filer_pb.LookupDirectoryEntryRequest) (*filer_pb.LookupDirectoryEntryResponse, error) {
	f.lookups++
	return &filer_pb.LookupDirectoryEntryResponse{Entry: f.entry}, nil
}

// bucketSeries counts the series of c that carry the given bucket label.
func bucketSeries(t *testing.T, c prometheus.Collector, bucket string) int {
	t.Helper()
	ch := make(chan prometheus.Metric)
	go func() {
		c.Collect(ch)
		close(ch)
	}()
	n := 0
	for m := range ch {
		var pm dto.Metric
		require.NoError(t, m.Write(&pm))
		for _, l := range pm.GetLabel() {
			if l.GetName() == "bucket" && l.GetValue() == bucket {
				n++
			}
		}
	}
	return n
}

func bucketLabelledCollectors() map[string]prometheus.Collector {
	return map[string]prometheus.Collector{
		"request_total":         stats_collect.S3RequestCounter,
		"request_seconds":       stats_collect.S3RequestHistogram,
		"time_to_first_byte":    stats_collect.S3TimeToFirstByteHistogram,
		"traffic_received":      stats_collect.S3BucketTrafficReceivedBytesCounter,
		"traffic_sent":          stats_collect.S3BucketTrafficSentBytesCounter,
		"traffic_sent_external": stats_collect.S3BucketExternalSentBytesCounter,
		"read_total":            stats_collect.S3ReadCounter,
		"write_total":           stats_collect.S3WriteCounter,
		"other_total":           stats_collect.S3OtherCounter,
	}
}

func assertBucketSeries(t *testing.T, bucket string, want int) {
	t.Helper()
	for name, c := range bucketLabelledCollectors() {
		assert.Equal(t, want, bucketSeries(t, c, bucket), "%s series for bucket %q", name, bucket)
	}
}

// assertLabelled checks that bucket has its series on the request, traffic
// and time-to-first-byte metrics and the given billing counter.
func assertLabelled(t *testing.T, bucket string, billing prometheus.Collector) {
	t.Helper()
	for name, c := range bucketLabelledCollectors() {
		if strings.HasSuffix(name, "_total") && !strings.HasPrefix(name, "request") {
			continue
		}
		assert.Equal(t, 1, bucketSeries(t, c, bucket), "%s series for bucket %q", name, bucket)
	}
	assert.Equal(t, 1, bucketSeries(t, billing, bucket), "billing series for bucket %q", bucket)
}

func newBucketLabelTestServer(t *testing.T, filer *lookupCountingFiler) *S3ApiServer {
	t.Helper()
	s3a := newHeadBucketTestServer(t, filer)
	s3a.bucketConfigCache = NewBucketConfigCache(time.Minute)
	return s3a
}

// serveTracked runs one request for path through track, with a handler that
// answers status and records every per-bucket metric a GET or PUT records.
func serveTracked(s3a *S3ApiServer, method, path string, status int) {
	handler := func(w http.ResponseWriter, r *http.Request) {
		TimeToFirstByte(r.Method, time.Now(), r)
		BucketTrafficReceived(1, r)
		BucketTrafficSent(1, r)
		w.WriteHeader(status)
	}
	router := mux.NewRouter()
	router.Path("/{bucket}").HandlerFunc(s3a.track(handler, method))
	router.Path("/{bucket}/{object:.+}").HandlerFunc(s3a.track(handler, method))
	router.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(method, path, nil))
}

// Scanner paths such as /login or /dashboard name buckets that do not exist;
// they must not create a single series labelled with that name, and the name is
// looked up once and then answered from the negative cache.
func TestTrackNeverLabelsMissingBucket(t *testing.T) {
	filer := &lookupCountingFiler{}
	s3a := newBucketLabelTestServer(t, filer)

	for _, bucket := range []string{"login-probe-metrics", "dashboard-probe-metrics"} {
		serveTracked(s3a, http.MethodGet, "/"+bucket, http.StatusNotFound)
		serveTracked(s3a, http.MethodGet, "/"+bucket+"/index.html", http.StatusNotFound)
		assertBucketSeries(t, bucket, 0)
	}
	assert.Equal(t, 2, filer.lookups, "each missing name is looked up once, then negatively cached")
}

// Names that cannot be bucket names are never looked up and never labelled.
func TestTrackNeverLooksUpInvalidBucketName(t *testing.T) {
	filer := &lookupCountingFiler{entry: &filer_pb.Entry{IsDirectory: true}}
	s3a := newBucketLabelTestServer(t, filer)

	for _, bucket := range []string{"_next", "RSC", "wp", "Api", "xn--probe", "192.168.1.1", "filemeta"} {
		serveTracked(s3a, http.MethodGet, "/"+bucket+"/static/chunk.js", http.StatusOK)
		assertBucketSeries(t, bucket, 0)
	}
	assert.Zero(t, filer.lookups, "an invalid bucket name must not reach the filer")
}

// A real bucket keeps its label on every metric, also when the gateway has not
// cached it yet, and is looked up at most once.
func TestTrackLabelsExistingBucket(t *testing.T) {
	const bucket = "metrics-label-real"
	t.Cleanup(func() { stats_collect.DeleteBucketMetrics(bucket) })
	filer := &lookupCountingFiler{entry: &filer_pb.Entry{Name: bucket, IsDirectory: true}}
	s3a := newBucketLabelTestServer(t, filer)

	serveTracked(s3a, http.MethodGet, "/"+bucket+"/object", http.StatusOK)
	serveTracked(s3a, http.MethodGet, "/"+bucket+"/object", http.StatusOK)

	assertLabelled(t, bucket, stats_collect.S3ReadCounter)
	assert.Equal(t, 2.0, testutil.ToFloat64(stats_collect.S3ReadCounter.WithLabelValues(bucket)), "every read on a real bucket is billed")
	assert.Zero(t, bucketSeries(t, stats_collect.S3WriteCounter, bucket))
	assert.Equal(t, 1, filer.lookups, "a cold bucket is looked up once, then served from the cache")
}

// A bucket in the config cache is labelled without a lookup, even when its
// name predates the S3 naming rules.
func TestTrackLabelsCachedBucket(t *testing.T) {
	const bucket = "Legacy_Metrics_Bucket"
	t.Cleanup(func() { stats_collect.DeleteBucketMetrics(bucket) })
	filer := &lookupCountingFiler{}
	s3a := newBucketLabelTestServer(t, filer)
	s3a.bucketConfigCache.Set(bucket, &BucketConfig{Name: bucket})

	serveTracked(s3a, http.MethodPut, "/"+bucket+"/object", http.StatusOK)

	assertLabelled(t, bucket, stats_collect.S3WriteCounter)
	assert.Equal(t, 1.0, testutil.ToFloat64(stats_collect.S3WriteCounter.WithLabelValues(bucket)))
	assert.Zero(t, filer.lookups)
}

// A denied request stays unlabelled, as before, and does not look the bucket up.
func TestTrackForbiddenStaysUnlabelled(t *testing.T) {
	const bucket = "metrics-label-denied"
	filer := &lookupCountingFiler{entry: &filer_pb.Entry{Name: bucket, IsDirectory: true}}
	s3a := newBucketLabelTestServer(t, filer)
	before := bucketSeries(t, stats_collect.S3RequestCounter, "")

	handler := func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusForbidden) }
	router := mux.NewRouter()
	router.Path("/{bucket}/{object:.+}").HandlerFunc(s3a.track(handler, "GET-denied-label-test"))
	router.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/"+bucket+"/object", nil))

	assert.Zero(t, bucketSeries(t, stats_collect.S3RequestCounter, bucket))
	assert.Zero(t, bucketSeries(t, stats_collect.S3RequestHistogram, bucket))
	assert.Equal(t, before+1, bucketSeries(t, stats_collect.S3RequestCounter, ""), "the denied request is counted without a bucket")
	assert.Zero(t, filer.lookups)
}

// Outside track a request has no known bucket, whatever its path says.
func TestMetricsBucketWithoutTrack(t *testing.T) {
	r := mux.SetURLVars(httptest.NewRequest(http.MethodGet, "/some-bucket/object", nil), map[string]string{"bucket": "some-bucket"})
	assert.Empty(t, metricsBucket(r))
}
