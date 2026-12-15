// capsolve —— powguard 端到端求解与验收 CLI。
//
// 用法：
//
//	capsolve -endpoint http://127.0.0.1:3000/twikoo/ [-secret <site secret>] [-workers 8]
//
// 流程：challenge →（本地 SHA-256 PoW 求解）→ redeem → siteverify → 重放 siteverify。
// 不带 -secret 时在 redeem 后停止（siteverify 需要密钥）。
// 退出码：0 = 全部通过；1 = 任一步失败。
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/sseaan/powguard/internal/protocol/format1"
	"github.com/sseaan/powguard/internal/protocol/sha256pow"
)

type challengeResp struct {
	Challenge struct {
		C int `json:"c"`
		S int `json:"s"`
		D int `json:"d"`
	} `json:"challenge"`
	Format     int    `json:"format"`
	Token      string `json:"token"`
	Expires    int64  `json:"expires"`
	Challenges []struct {
		Protocol string `json:"protocol"`
		Payload  struct {
			Salt   string `json:"salt"`
			Target string `json:"target"`
		} `json:"payload"`
	} `json:"challenges"`
}

// solutionsV2 输出 format-2 解：[{nonce: N}, ...]（sha256-pow）。
func solutionsV2(ch challengeResp, workers int) ([]map[string]any, error) {
	for _, c := range ch.Challenges {
		if c.Protocol != "sha256-pow" {
			return nil, fmt.Errorf("不支持的协议：%s", c.Protocol)
		}
	}
	out := make([]map[string]any, len(ch.Challenges))
	jobs := make(chan int, len(ch.Challenges))
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				c := ch.Challenges[i]
				out[i] = map[string]any{"nonce": sha256pow.Solve(c.Payload.Salt, c.Payload.Target)}
			}
		}()
	}
	for i := range ch.Challenges {
		jobs <- i
	}
	close(jobs)
	wg.Wait()
	return out, nil
}

type redeemResp struct {
	Success bool   `json:"success"`
	Token   string `json:"token"`
	Expires int64  `json:"expires"`
	Error   string `json:"error"`
}

type siteverifyResp struct {
	Success *bool  `json:"success"`
	Error   string `json:"error"`
}

func expectedRejection(status int, response siteverifyResp) bool {
	return status == http.StatusNotFound && response.Success != nil && !*response.Success && response.Error == "Token not found"
}

func postJSON(client *http.Client, url string, body any, out any) (*http.Response, error) {
	var reader io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		reader = bytes.NewReader(b)
	}
	req, err := http.NewRequest(http.MethodPost, url, reader)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return resp, err
	}
	if out != nil {
		if err := json.Unmarshal(raw, out); err != nil {
			return resp, fmt.Errorf("HTTP %d 响应不是有效 JSON: %w", resp.StatusCode, err)
		}
	}
	return resp, nil
}

func solve(ch challengeResp, workers int) []int64 {
	jobs := make(chan int, ch.Challenge.C)
	results := make([]int64, ch.Challenge.C)
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				salt, target := format1.SaltAndTarget(ch.Token, i+1, ch.Challenge.S, ch.Challenge.D)
				results[i] = sha256pow.Solve(salt, target)
			}
		}()
	}
	for i := 0; i < ch.Challenge.C; i++ {
		jobs <- i
	}
	close(jobs)
	wg.Wait()
	return results
}

func run(endpoint, secret string, workers int, out io.Writer) error {
	return runWithClient(endpoint, secret, workers, out, &http.Client{Timeout: 15 * time.Second})
}

func runWithClient(endpoint, secret string, workers int, out io.Writer, client *http.Client) error {
	if workers < 1 || workers > format1.MaxChallengeCount {
		return fmt.Errorf("workers 必须在 1 到 %d 之间", format1.MaxChallengeCount)
	}
	if client == nil {
		return errors.New("HTTP client 不能为空")
	}
	// 1. challenge
	var ch challengeResp
	resp, err := postJSON(client, endpoint+"challenge", nil, &ch)
	if err != nil {
		return fmt.Errorf("challenge 请求失败: %w", err)
	}
	if resp.StatusCode != http.StatusOK || ch.Token == "" || (ch.Format != 0 && ch.Format != 1 && ch.Format != 2) {
		return fmt.Errorf("challenge 失败: status=%d body=%+v", resp.StatusCode, ch)
	}
	if ch.Format == 2 {
		if len(ch.Challenges) > format1.MaxChallengeCount {
			return fmt.Errorf("challenge 数量超出上限：%d", len(ch.Challenges))
		}
		fmt.Fprintf(out, "challenge: format=2 protocols=sha256-pow×%d expires=%d\n", len(ch.Challenges), ch.Expires)
	} else {
		cfg := format1.ChallengeConfig{Count: ch.Challenge.C, Size: ch.Challenge.S, Difficulty: ch.Challenge.D}
		if err := cfg.Validate(); err != nil {
			return fmt.Errorf("challenge 参数无效: %w", err)
		}
		fmt.Fprintf(out, "challenge: c=%d s=%d d=%d expires=%d\n", ch.Challenge.C, ch.Challenge.S, ch.Challenge.D, ch.Expires)
	}

	// 2. solve（format-1 或 format-2）
	t0 := time.Now()
	var body map[string]any
	if ch.Format == 2 {
		sols, err := solutionsV2(ch, workers)
		if err != nil {
			return err
		}
		body = map[string]any{"token": ch.Token, "solutions": sols}
		fmt.Fprintf(out, "solved:    %d 个 sha256-pow 挑战（format-2），耗时 %s\n", len(sols), time.Since(t0).Round(time.Millisecond))
	} else {
		sols := solve(ch, workers)
		body = map[string]any{"token": ch.Token, "solutions": sols}
		fmt.Fprintf(out, "solved:    %d 个挑战（format-1），耗时 %s\n", len(sols), time.Since(t0).Round(time.Millisecond))
	}

	// 3. redeem
	var rd redeemResp
	resp, err = postJSON(client, endpoint+"redeem", body, &rd)
	if err != nil {
		return fmt.Errorf("redeem 请求失败: %w", err)
	}
	if resp.StatusCode != http.StatusOK || !rd.Success || rd.Token == "" {
		return fmt.Errorf("redeem 失败: status=%d resp=%+v", resp.StatusCode, rd)
	}
	fmt.Fprintf(out, "redeem:    success token=%s expires=%d\n", rd.Token, rd.Expires)

	if secret == "" {
		fmt.Fprintln(out, "siteverify 跳过（未提供 -secret）")
		return nil
	}

	// 4. siteverify（模拟 Twikoo 服务端调用）
	url := strings.TrimSuffix(endpoint, "/") + "/siteverify"
	var sv siteverifyResp
	resp, err = postJSON(client, url, map[string]string{"secret": secret, "response": rd.Token}, &sv)
	if err != nil {
		return fmt.Errorf("siteverify 请求失败: %w", err)
	}
	if resp.StatusCode != http.StatusOK || sv.Success == nil || !*sv.Success {
		return fmt.Errorf("siteverify 失败: status=%d resp=%+v", resp.StatusCode, sv)
	}
	fmt.Fprintln(out, "siteverify: success（一次性消费成功）")

	// 5. 重放必须失败，且必须是业务预期的 404，不能把错误页当成成功。
	var replay siteverifyResp
	resp, err = postJSON(client, url, map[string]string{"secret": secret, "response": rd.Token}, &replay)
	if err != nil {
		return fmt.Errorf("重放请求失败: %w", err)
	}
	if !expectedRejection(resp.StatusCode, replay) {
		return fmt.Errorf("重放验收未得到预期拒绝: status=%d error=%q", resp.StatusCode, replay.Error)
	}
	fmt.Fprintf(out, "replay:    正确被拒绝 (status=%d, %q)\n", resp.StatusCode, replay.Error)
	fmt.Fprintln(out, "OK: challenge → solve → redeem → siteverify → replay-rejected")
	return nil
}

func main() {
	endpoint := flag.String("endpoint", "http://127.0.0.1:3000/twikoo/", "站点 endpoint（含尾斜杠）")
	secret := flag.String("secret", "", "site secret（提供则继续 siteverify 验收）")
	workers := flag.Int("workers", 8, "求解并发 worker 数")
	flag.Parse()

	// 未显式填写 endpoint 或误去掉协议时，在发请求前给出明确错误。
	if !strings.HasPrefix(*endpoint, "http://") && !strings.HasPrefix(*endpoint, "https://") {
		fmt.Fprintln(os.Stderr, "FAIL: endpoint 必须以 http:// 或 https:// 开头")
		os.Exit(1)
	}
	if err := run(*endpoint, *secret, *workers, os.Stdout); err != nil {
		fmt.Fprintf(os.Stderr, "FAIL: %v\n", err)
		os.Exit(1)
	}
}
