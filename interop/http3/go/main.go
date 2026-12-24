// Command h3go runs the HTTP/3 checks of interop/http3/run.py with quic-go, against the proxy.
// It prints one line per check: `ok <check>` or `FAILED <check>: <reason>`. The driver checks the
// access log of the proxy as well: the request must have come over HTTP/3.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

const (
	mb          = 1 << 20
	checkBudget = 120 * time.Second
)

var (
	base = flag.String("base", "", "https://ip:port of the proxy")
	host = flag.String("host", "a.test", "name of the site: Host header and the name the certificate must have")
	ca   = flag.String("ca", "", "PEM file with the certificate that the proxy presents")
	name = flag.String("name", "go", "the first part of every path; the access log is searched by it")
)

type check struct {
	name string
	run  func(ctx context.Context, c *http.Client) error
}

func main() {
	flag.Parse()
	if *base == "" || *ca == "" {
		fmt.Fprintln(os.Stderr, "usage: h3go -base https://ip:port -host a.test -ca cert.pem [-name go]")
		os.Exit(2)
	}
	pemData, err := os.ReadFile(*ca)
	if err != nil {
		fail(err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemData) {
		fail(fmt.Errorf("%s: no certificate", *ca))
	}
	rt := &http3.Transport{
		TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: *host},
		QUICConfig:      &quic.Config{MaxIdleTimeout: 30 * time.Second},
	}
	defer rt.Close()
	c := &http.Client{Transport: rt}

	failed := 0
	for _, ck := range checks() {
		ctx, cancel := context.WithTimeout(context.Background(), checkBudget)
		err := ck.run(ctx, c)
		cancel()
		if err != nil {
			failed++
			fmt.Printf("FAILED %s: %v\n", ck.name, err)
		} else {
			fmt.Printf("ok %s\n", ck.name)
		}
	}
	if failed > 0 {
		os.Exit(1)
	}
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "h3go:", err)
	os.Exit(1)
}

// pattern is the body that the checks send and receive: the backend makes the same bytes.
func pattern(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte((i * 7) % 256)
	}
	return b
}

func sha(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// do sends one request to /<name>/<rel> and reads the whole answer.
func do(ctx context.Context, c *http.Client, method, rel string, body io.Reader) (*http.Response, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, *base+"/"+*name+"/"+rel, body)
	if err != nil {
		return nil, nil, err
	}
	req.Host = *host
	resp, err := c.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	return resp, b, err
}

// expect is a request whose answer must be 200 with exactly this body.
func expect(ctx context.Context, c *http.Client, rel, want string) error {
	resp, b, err := do(ctx, c, http.MethodGet, rel, nil)
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK || string(b) != want {
		return fmt.Errorf("status %d, body %q, want %q", resp.StatusCode, trim(b), want)
	}
	if resp.ProtoMajor != 3 {
		return fmt.Errorf("the client got %s", resp.Proto)
	}
	return nil
}

func trim(b []byte) string {
	if len(b) > 120 {
		return string(b[:120]) + "..."
	}
	return string(b)
}

// trailing is a request body after which the trailer X-Check-Trailer is set.
type trailing struct {
	r    io.Reader
	req  *http.Request
	done bool
}

func (t *trailing) Read(p []byte) (int, error) {
	n, err := t.r.Read(p)
	if err == io.EOF && !t.done {
		t.req.Trailer.Set("X-Check-Trailer", "from-"+*name)
		t.done = true
	}
	return n, err
}

func checks() []check {
	return []check{
		{"get", func(ctx context.Context, c *http.Client) error {
			return expect(ctx, c, "get", "ok GET /"+*name+"/get")
		}},
		{"head", func(ctx context.Context, c *http.Client) error {
			resp, b, err := do(ctx, c, http.MethodHead, "head", nil)
			if err != nil {
				return err
			}
			if resp.StatusCode != http.StatusOK || len(b) != 0 {
				return fmt.Errorf("status %d, %d bytes of body", resp.StatusCode, len(b))
			}
			return nil
		}},
		{"post-5mb", func(ctx context.Context, c *http.Client) error {
			body := pattern(5 * mb)
			resp, b, err := do(ctx, c, http.MethodPost, "post-5mb", bytes.NewReader(body))
			if err != nil {
				return err
			}
			want := fmt.Sprintf("len=%d sha256=%s", len(body), sha(body))
			if resp.StatusCode != http.StatusOK || string(b) != want {
				return fmt.Errorf("status %d, body %q, want %q", resp.StatusCode, trim(b), want)
			}
			return nil
		}},
		{"download-20mb", func(ctx context.Context, c *http.Client) error {
			want := pattern(20 * mb)
			resp, b, err := do(ctx, c, http.MethodGet, "download-20mb?size="+fmt.Sprint(len(want)), nil)
			if err != nil {
				return err
			}
			if resp.StatusCode != http.StatusOK || len(b) != len(want) {
				return fmt.Errorf("status %d, %d bytes of %d", resp.StatusCode, len(b), len(want))
			}
			if got := resp.Header.Get("X-Body-SHA256"); got != sha(b) {
				return fmt.Errorf("sha256 %s, the server said %s", sha(b), got)
			}
			return nil
		}},
		{"concurrent-50", func(ctx context.Context, c *http.Client) error {
			var wg sync.WaitGroup
			errs := make(chan error, 50)
			for i := 0; i < 50; i++ {
				wg.Add(1)
				go func(i int) {
					defer wg.Done()
					rel := fmt.Sprintf("concurrent-50/%d", i)
					if err := expect(ctx, c, rel, fmt.Sprintf("ok GET /%s/%s", *name, rel)); err != nil {
						errs <- fmt.Errorf("request %d: %w", i, err)
					}
				}(i)
			}
			wg.Wait()
			close(errs)
			for err := range errs {
				return err
			}
			return nil
		}},
		{"cancel", func(ctx context.Context, c *http.Client) error {
			cctx, cancel := context.WithCancel(ctx)
			defer cancel()
			req, err := http.NewRequestWithContext(cctx, http.MethodGet, *base+"/"+*name+"/cancel?size="+fmt.Sprint(20*mb), nil)
			if err != nil {
				return err
			}
			req.Host = *host
			resp, err := c.Do(req)
			if err != nil {
				return err
			}
			defer resp.Body.Close()
			if _, err := io.ReadFull(resp.Body, make([]byte, 64<<10)); err != nil {
				return fmt.Errorf("no body before the cancel: %w", err)
			}
			others := make(chan error, 3)
			for i := 0; i < 3; i++ {
				go func(i int) {
					others <- expect(ctx, c, fmt.Sprintf("cancel/other/%d", i), fmt.Sprintf("ok GET /%s/cancel/other/%d", *name, i))
				}(i)
			}
			for i := 0; i < 3; i++ {
				if err := <-others; err != nil {
					return fmt.Errorf("a request next to the cancelled one: %w", err)
				}
			}
			cancel()
			if _, err := io.ReadAll(resp.Body); err == nil {
				return fmt.Errorf("the cancelled request was read to its end")
			}
			return nil
		}},
		// The proxy takes the trailers of a request only from HTTP/2 servers: to an HTTP/1.1
		// backend it drops them on purpose, because many servers merge trailers into the head
		// (crates/uniproxy-http/src/server_conn.rs, takes_trailers). So the check is that the request
		// with trailers is answered, the backend got the whole body, and it saw no trailer.
		{"trailers", func(ctx context.Context, c *http.Client) error {
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, *base+"/"+*name+"/trailers", nil)
			if err != nil {
				return err
			}
			req.Host = *host
			req.Trailer = http.Header{"X-Check-Trailer": nil}
			body := []byte("with trailers")
			req.Body = io.NopCloser(&trailing{r: bytes.NewReader(body), req: req})
			resp, err := c.Do(req)
			if err != nil {
				return err
			}
			defer resp.Body.Close()
			b, _ := io.ReadAll(resp.Body)
			want := fmt.Sprintf("len=%d sha256=%s", len(body), sha(body))
			if resp.StatusCode != http.StatusOK || string(b) != want {
				return fmt.Errorf("status %d, the backend got %q, want %q", resp.StatusCode, trim(b), want)
			}
			if saw := resp.Header.Get("X-Backend-Saw"); !strings.HasSuffix(saw, "trailers=") {
				return fmt.Errorf("the backend saw trailers: %q", saw)
			}
			return nil
		}},
		{"idle", func(ctx context.Context, c *http.Client) error {
			if err := expect(ctx, c, "idle/1", "ok GET /"+*name+"/idle/1"); err != nil {
				return err
			}
			time.Sleep(4 * time.Second)
			return expect(ctx, c, "idle/2", "ok GET /"+*name+"/idle/2")
		}},
		{"reload", func(ctx context.Context, c *http.Client) error {
			// The driver sends SIGHUP to the proxy while this one waits in the backend.
			if err := expect(ctx, c, "reload?ms=4000", "ok GET /"+*name+"/reload"); err != nil {
				return fmt.Errorf("the slow request: %w", err)
			}
			return expect(ctx, c, "reload/after", "ok GET /"+*name+"/reload/after")
		}},
	}
}
