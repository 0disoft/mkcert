package main

import (
	"context"
	"io"
	"net/http"
	"strconv"
)

func verifyHostProbes(ctx context.Context, results []nodeProbeResult) error {
	transport := &http.Transport{DisableKeepAlives: true}
	client := &http.Client{
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return verifyRuntimeProbeResults(ctx, "host", results, func(ctx context.Context, result *nodeProbeResult) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://127.0.0.1:"+strconv.Itoa(result.Port)+result.Path, nil)
		if err != nil {
			result.ReasonCode = "probe_response_invalid"
			return
		}
		req.Header.Set("Accept", "application/json")
		res, err := client.Do(req)
		if err == nil {
			defer res.Body.Close()
			var body []byte
			body, err = io.ReadAll(io.LimitReader(res.Body, runtimeProbeBodyLimit+1))
			if err == nil {
				if len(body) > runtimeProbeBodyLimit {
					result.ReasonCode = "probe_response_invalid"
					return
				}
				checkRuntimeProbeResponse(res.StatusCode, body, result)
				return
			}
		}
		result.ReasonCode = "probe_unreachable"
		if ctx.Err() != nil {
			result.ReasonCode = "probe_timeout"
		}
	})
}
