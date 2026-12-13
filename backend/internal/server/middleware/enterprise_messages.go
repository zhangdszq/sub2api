package middleware

import (
	"net/http"
	"regexp"

	"github.com/Wei-Shaw/sub2api/internal/pkg/httputil"
	"github.com/Wei-Shaw/sub2api/internal/pkg/requestmodel"
	"github.com/Wei-Shaw/sub2api/internal/service"
	"github.com/gin-gonic/gin"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

// The control plane provisions one restricted identity per enterprise via
// ensureEnterpriseUserMapping. Neither key names nor client headers convey ownership.
var enterpriseIdentity = regexp.MustCompile(`^org-[a-z0-9-]+@enterprise[.]anytoken[.]internal$`)

func enterpriseMessagesKey(key *service.APIKey) bool {
	return key != nil && key.User != nil && key.UserID > 0 && key.User.ID == key.UserID &&
		key.User.RestrictPublicGroups && enterpriseIdentity.MatchString(key.User.Email)
}

// EnterpriseMessagesCompatibility runs after authentication, original-body
// observation and duplicate-field rejection. Scheduling remains unchanged.
func EnterpriseMessagesCompatibility() gin.HandlerFunc {
	return func(c *gin.Context) {
		if c.Request.Method != http.MethodPost || c.Request.URL.EscapedPath() != "/v1/messages" {
			c.Next()
			return
		}
		key, _ := GetAPIKeyFromContext(c)
		body, ok := c.Request.Body.(*httputil.PrereadBody)
		if ok && enterpriseMessagesKey(key) {
			if clean := compatibleMessagesBody(body.Bytes()); clean != nil {
				requestmodel.ResetRequestBody(c.Request, clean)
			}
		}
		c.Next()
	}
}

func compatibleMessagesBody(raw []byte) []byte {
	if len(raw) > 512*1024 || !gjson.GetBytes(raw, "shared_space_id").Exists() ||
		gjson.GetBytes(raw, "model").Str != "claude-opus-5-5" || !gjson.ValidBytes(raw) {
		return nil
	}
	max := gjson.GetBytes(raw, "max_tokens")
	if max.Type != gjson.Number || max.Int() < 1 || max.Int() > 32000 || max.Float() != float64(max.Int()) {
		return nil
	}
	uid := gjson.GetBytes(raw, "uid")
	if uid.Exists() && (uid.Type != gjson.String || uid.Str != "") {
		return nil
	}
	clean, err := sjson.DeleteBytes(raw, "shared_space_id")
	if err == nil && uid.Exists() {
		clean, err = sjson.DeleteBytes(clean, "uid")
	}
	if err == nil && gjson.GetBytes(clean, "version").Exists() {
		clean, err = sjson.DeleteBytes(clean, "version")
	}
	if err != nil || service.ValidateAnthropicMessagesTopLevelFields(clean) != nil {
		return nil
	}
	return clean
}
