// Package metrics exposes a tiny Prometheus-compatible registry without
// pulling a client library into the static build.
package metrics

import (
	"fmt"
	"net/http"
	"sort"
	"sync"
)

// Registry holds counters and gauges.
type Registry struct {
	mu       sync.RWMutex
	counters map[string]float64
	gauges   map[string]float64
	funcs    map[string]func() float64
}

// New creates an empty registry.
func New() *Registry {
	return &Registry{
		counters: map[string]float64{},
		gauges:   map[string]float64{},
		funcs:    map[string]func() float64{},
	}
}

// Inc adds to a counter.
func (r *Registry) Inc(name string, delta float64) {
	r.mu.Lock()
	r.counters[name] += delta
	r.mu.Unlock()
}

// Set sets a gauge.
func (r *Registry) Set(name string, value float64) {
	r.mu.Lock()
	r.gauges[name] = value
	r.mu.Unlock()
}

// Gauge registers a computed gauge.
func (r *Registry) Gauge(name string, fn func() float64) {
	r.mu.Lock()
	r.funcs[name] = fn
	r.mu.Unlock()
}

// Handler serves the Prometheus text format.
func (r *Registry) Handler(w http.ResponseWriter, _ *http.Request) {
	r.mu.RLock()
	names := make([]string, 0, len(r.counters))
	for name := range r.counters {
		names = append(names, name)
	}
	sort.Strings(names)
	counters := make(map[string]float64, len(r.counters))
	for k, v := range r.counters {
		counters[k] = v
	}
	gauges := make(map[string]float64, len(r.gauges))
	for k, v := range r.gauges {
		gauges[k] = v
	}
	funcs := make(map[string]func() float64, len(r.funcs))
	for k, v := range r.funcs {
		funcs[k] = v
	}
	r.mu.RUnlock()

	w.Header().Set("Content-Type", "text/plain; version=0.0.4")
	for _, name := range names {
		fmt.Fprintf(w, "# TYPE %s counter\n%s %g\n", name, name, counters[name])
	}
	gaugeNames := make([]string, 0, len(gauges)+len(funcs))
	for name := range gauges {
		gaugeNames = append(gaugeNames, name)
	}
	for name := range funcs {
		gaugeNames = append(gaugeNames, name)
	}
	sort.Strings(gaugeNames)
	for _, name := range gaugeNames {
		value := gauges[name]
		if fn, ok := funcs[name]; ok {
			value = fn()
		}
		fmt.Fprintf(w, "# TYPE %s gauge\n%s %g\n", name, name, value)
	}
}
