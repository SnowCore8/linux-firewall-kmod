// HTTP 认证面：契约的 auth=required / auth=none 两组在 Go 侧的唯一落点。
package http

import (
	"crypto/subtle"
	"encoding/base64"
	"io"
	"net/http"
	"strings"

	"github.com/snowcore8/linux-firewall-kmod/daemon/internal/httpcontract"
)

// 认证失败的两句文本是契约 errmodel AUTH_UNAUTHORIZED 的 body 原文，拆开写是为了让
// "401 Unauthorized" 这段字面量在源码里逐字可见（门禁按它核对契约声明的响应体），
// 尾换行则由 net/http 的纯文本写法补上。
const (
	authUnauthorizedText = "401 Unauthorized"
	authUnauthorizedBody = authUnauthorizedText + "\n"
)

// RequireAuth 包装 handler，实现契约的 auth=required 组（静态凭据）。
//
// 生产路径用 APIHandlers.RequireAuth：它优先走凭据的活取值，SIGHUP 换凭据后下一次
// 请求立即生效。本函数保留静态形态供用例与未接活配置的装配使用。
func RequireAuth(username, password string, lockout *AuthLockout, next http.HandlerFunc) http.HandlerFunc {
	// 两项都空：未配置认证，原样交回 next——不套一层「永远放行」的闭包，免得装饰链
	// 上多一个看不出语义的中转。
	if username == "" && password == "" {
		return next
	}
	// 半配置（只填一项）：契约判它失败，而且是**结构性**失败——另一半是空串，任何
	// 请求都不可能同时匹配两项，所以不必等比较结果，直接拒。留在比较里靠
	// sameCredential("", "") 恰好为真来放行，等于把「密码留空」当成「密码是空串」，
	// 一个笔误就把整个 API 敞开。
	if username == "" || password == "" {
		return alwaysUnauthorized
	}
	return RequireAuthFunc(func() (string, string) { return username, password }, lockout, next)
}

// RequireAuthFunc 是每请求读取凭据的认证中间件。
//
// getCreds 必须在每次请求时调用（组合根传入带 config 读锁的闭包），返回值才代表
// 「此刻」的配置。把凭据在注册路由时拷进闭包会让 SIGHUP 改密永远不生效——旧口令
// 在进程生命周期内一直可用，与 docs/zh/architecture/daemon.md 的「每请求读取」矛盾。
func RequireAuthFunc(getCreds func() (username, password string), lockout *AuthLockout, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		username, password := getCreds()
		// 两项都空：未配置认证，全部放行；半配置：结构性拒绝（理由见 RequireAuth）。
		if username == "" && password == "" {
			next(w, r)
			return
		}
		if username == "" || password == "" {
			alwaysUnauthorized(w, r)
			return
		}
		// 先过锁定门：锁定期内连正确凭据也拒（契约 auth 段）。
		if !lockout.Allow() {
			unauthorized(w)
			return
		}
		u, p, ok := requestCredentials(r)
		if !ok {
			// **没带**凭据不计入失败次数：面板加载时第一批请求本来就匿名，把「未携带」
			// 也算成失败会让正常打开页面的人把 API 锁死。只有带了且带错才算尝试。
			unauthorized(w)
			return
		}
		if !sameCredential(u, username) || !sameCredential(p, password) {
			lockout.RecordFailure()
			unauthorized(w)
			return
		}
		lockout.RecordSuccess()
		next(w, r)
	}
}

// RequireAuth 是 APIHandlers 的认证包装入口：凭据活取值优先。
//
// 路由注册时调用的是它（表达式里保留 RequireAuth 字样，契约校验器按名字识别
// auth=required 组）。credentials 为 nil 时回落到注册期传入的静态值。
func (h *APIHandlers) RequireAuth(next http.HandlerFunc) http.HandlerFunc {
	if h.credentials != nil {
		return RequireAuthFunc(h.credentials, h.lockout, next)
	}
	return RequireAuth(h.username, h.password, h.lockout, next)
}

// alwaysUnauthorized 是半配置凭据下的 auth=required 面：整组端点一律 401。
func alwaysUnauthorized(w http.ResponseWriter, _ *http.Request) {
	unauthorized(w)
}

// requestCredentials 按「请求头优先、query 兜底」取出 Basic 凭据。
//
// 只做解码，不比较：比较留在 RequireAuth 里，好让常量时间比较的位置一目了然。
func requestCredentials(r *http.Request) (user, pass string, ok bool) {
	if u, p, present := r.BasicAuth(); present {
		return u, p, true
	}
	token := r.URL.Query().Get(httpcontract.AuthTokenQuery)
	if token == "" {
		return "", "", false
	}
	// 前端用 window.btoa 生成，即标准 base64（带填充）；URL 里可能出现的是被
	// 转义过的 '+' '/'，r.URL.Query() 已解过百分号，这里不再做字符替换。
	raw, err := base64.StdEncoding.DecodeString(token)
	if err != nil {
		return "", "", false
	}
	user, pass, found := strings.Cut(string(raw), ":")
	if !found {
		return "", "", false
	}
	return user, pass, true
}

// sameCredential 常量时间比较单个凭据字段。
//
// 长度不同时 subtle.ConstantTimeCompare 返回 0，这里不必特判：长度本身不算秘密，
// 而把「长度相同吗」做成早退分支反而多留一条计时侧信道。
func sameCredential(got, want string) bool {
	return subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1
}

// unauthorized 写契约声明的 401 纯文本响应。
func unauthorized(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusUnauthorized)
	// 体是固定字符串，写失败的只有客户端已断开这一类；无的可行动作，故忽略返回值。
	_, _ = io.WriteString(w, authUnauthorizedBody)
}
