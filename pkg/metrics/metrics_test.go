package metrics

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"

	"github.com/argoproj/argo-events/pkg/shared/logging"
)

func TestRun(t *testing.T) {
	port := 9090
	m := NewMetrics("test-ns")
	go m.Run(logging.WithLogger(context.Background(), logging.NewArgoEventsLogger()), fmt.Sprintf(":%d", port))
	time.Sleep(1 * time.Second)
	resp, err := http.Get(fmt.Sprintf("http://localhost:%d/metrics", port))
	assert.Nil(t, err)
	assert.Equal(t, resp.StatusCode, 200)
}

func TestReadyzHandler(t *testing.T) {
	m := &Metrics{}
	h := m.readyzHandler()

	rec := httptest.NewRecorder()
	h(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	assert.Equal(t, http.StatusOK, rec.Code, "no check set")

	m.SetReadiness(func() error { return errors.New("no SVID yet") })
	rec = httptest.NewRecorder()
	h(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	assert.Equal(t, http.StatusServiceUnavailable, rec.Code)
	assert.Contains(t, rec.Body.String(), "no SVID yet")

	m.SetReadiness(func() error { return nil })
	rec = httptest.NewRecorder()
	h(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	assert.Equal(t, http.StatusOK, rec.Code)
}
