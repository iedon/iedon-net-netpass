// Package i18n provides minimal server-side localization for API error
// messages. UI strings are localized in the frontend (vue-i18n).
package i18n

const DefaultLocale = "en-US"

// catalog[locale][key] = message. Missing keys fall back to en-US, then the
// key itself.
var catalog = map[string]map[string]string{
	"en-US": {
		"error.unauthenticated":   "Authentication required.",
		"error.forbidden":         "You do not have permission to perform this action.",
		"error.not_found":         "The requested resource was not found.",
		"error.validation":        "The submitted data is invalid.",
		"error.conflict":          "The request conflicts with the current state.",
		"error.internal":          "An internal error occurred.",
		"error.upstream":          "An upstream service is unavailable.",
		"password.too_weak":       "Password does not meet the required strength rules.",
		"password.cleared":        "Your network password has been cleared.",
		"password.updated":        "Your network password has been updated.",
	},
	"zh-CN": {
		"error.unauthenticated":   "需要登录。",
		"error.forbidden":         "您没有执行此操作的权限。",
		"error.not_found":         "未找到请求的资源。",
		"error.validation":        "提交的数据无效。",
		"error.conflict":          "请求与当前状态冲突。",
		"error.internal":          "发生内部错误。",
		"error.upstream":          "上游服务不可用。",
		"password.too_weak":       "口令不满足强度要求。",
		"password.cleared":        "您的上网口令已清空。",
		"password.updated":        "您的上网口令已更新。",
	},
	"zh-TW": {
		"error.unauthenticated":   "需要登入。",
		"error.forbidden":         "您沒有執行此操作的權限。",
		"error.not_found":         "找不到請求的資源。",
		"error.validation":        "提交的資料無效。",
		"error.conflict":          "請求與目前狀態衝突。",
		"error.internal":          "發生內部錯誤。",
		"error.upstream":          "上游服務不可用。",
		"password.too_weak":       "口令不符合強度要求。",
		"password.cleared":        "您的上網口令已清空。",
		"password.updated":        "您的上網口令已更新。",
	},
	"ja-JP": {
		"error.unauthenticated":   "認証が必要です。",
		"error.forbidden":         "この操作を行う権限がありません。",
		"error.not_found":         "要求されたリソースが見つかりません。",
		"error.validation":        "送信されたデータが無効です。",
		"error.conflict":          "リクエストが現在の状態と競合しています。",
		"error.internal":          "内部エラーが発生しました。",
		"error.upstream":          "上流サービスが利用できません。",
		"password.too_weak":       "パスワードが必要な強度を満たしていません。",
		"password.cleared":        "ネットワークパスワードを削除しました。",
		"password.updated":        "ネットワークパスワードを更新しました。",
	},
}

// T returns the localized message for key in locale, falling back to the
// default locale and then to the key itself.
func T(locale, key string) string {
	if m, ok := catalog[locale]; ok {
		if s, ok := m[key]; ok {
			return s
		}
	}
	if s, ok := catalog[DefaultLocale][key]; ok {
		return s
	}
	return key
}

// Has reports whether locale is in the catalog.
func Has(locale string) bool {
	_, ok := catalog[locale]
	return ok
}
