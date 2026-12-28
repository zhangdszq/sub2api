package service

import (
	"context"
	"errors"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/tidwall/gjson"
)

// Check the public SKU before forwarding. Deployment names are local aliases.
func (s *OpenAIGatewayService) azurePriceAllowed(ctx context.Context, c *gin.Context, a *Account, model string) bool {
	if !managedAzureAccount(a) {
		return true
	}
	value, _ := c.Get("api_key")
	key, _ := value.(*APIKey)
	if key == nil {
		return false
	}
	if azurePolicy(a).number("perRequest") > 0 {
		return true
	}
	priced, _ := s.hasIdentifiedOpenAIResponsePricing(ctx, model, key)
	return priced
}
func (s *OpenAIGatewayService) requireAzurePrice(ctx context.Context, c *gin.Context, a *Account, body []byte) error {
	if !managedAzureAccount(a) {
		return nil
	}
	if !s.azurePriceAllowed(ctx, c, a, gjson.GetBytes(body, "model").String()) {
		return azureConfigurationError(c, "Azure model pricing is required")
	}
	if !azureSearchPriced(a, body) {
		return azureConfigurationError(c, "Azure Bing search pricing is required")
	}
	return nil
}
func azureSearchPriced(a *Account, body []byte) bool {
	if managedAzureAccount(a) && azurePolicy(a).number("bingPerThousand") <= 0 {
		if gjson.GetBytes(body, "web_search_options").IsObject() {
			return false
		}
		for _, tool := range gjson.GetBytes(body, "tools").Array() {
			if strings.HasPrefix(tool.Get("type").String(), "web_search") {
				return false
			}
		}
	}
	return true
}
func azureConfigurationError(c *gin.Context, msg string) error {
	c.AbortWithStatusJSON(503, gin.H{"error": gin.H{"type": "configuration_error", "message": msg}})
	return errors.New(msg)
}
func adjustAzureCost(a *Account, u OpenAIUsage, cost *CostBreakdown, multiplier float64) *CostBreakdown {
	if !managedAzureAccount(a) {
		return cost
	}
	p := azurePolicy(a)
	if p["waiveEmptyFailure"] == true && u.emptyFailure && u.OutputTokens == 0 && u.ImageOutputTokens == 0 && u.bingRequests == 0 {
		return &CostBreakdown{}
	}
	if cost == nil {
		cost = &CostBreakdown{}
	}
	if fixed := p.number("perRequest"); fixed > 0 {
		cost = &CostBreakdown{TotalCost: fixed, ActualCost: fixed * multiplier, BillingMode: "per_request"}
	}
	if u.bingRequests > 0 {
		fee := float64(u.bingRequests) * p.number("bingPerThousand") / 1000
		cost.TotalCost += fee
		cost.ActualCost += fee * multiplier
	}
	return cost
}

func preserveAzureUsage(next, prior OpenAIUsage) OpenAIUsage {
	if next.bingRequests == 0 {
		next.bingRequests = prior.bingRequests
	}
	next.emptyFailure = next.emptyFailure || prior.emptyFailure
	return next
}

func AzureSearchLimit(body []byte) int {
	if gjson.GetBytes(body, "web_search_options").IsObject() {
		return 1
	}
	for _, t := range gjson.GetBytes(body, "tools").Array() {
		if strings.HasPrefix(t.Get("type").String(), "web_search") {
			n := gjson.GetBytes(body, "max_tool_calls").Int()
			if n <= 0 {
				return 1
			}
			return int(n)
		}
	}
	return 0
}
