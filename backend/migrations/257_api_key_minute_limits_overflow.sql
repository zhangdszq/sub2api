-- AnyToken bridge keys: per-minute limits and one-hop cross-pool overflow.
-- rpm_limit: 每自然分钟请求数上限（0 = 不限制），计数键 rpm:k:{api_key_id}:{minute}。
-- tpm_limit: 每自然分钟 token 上限（input + output + cache_creation，不含 cache_read；0 = 不限制），
--            计数键 tpm:k:{api_key_id}:{minute}。
-- overflow_group_id: Key 自身分组选不到可用账号时再选一次的分组（NULL = 不溢出，只溢出一跳）。
ALTER TABLE api_keys ADD COLUMN IF NOT EXISTS rpm_limit integer NOT NULL DEFAULT 0;
ALTER TABLE api_keys ADD COLUMN IF NOT EXISTS tpm_limit integer NOT NULL DEFAULT 0;
ALTER TABLE api_keys ADD COLUMN IF NOT EXISTS overflow_group_id bigint NULL;

COMMENT ON COLUMN api_keys.rpm_limit IS 'API Key 每分钟请求数上限；0 表示不限制。';
COMMENT ON COLUMN api_keys.tpm_limit IS 'API Key 每分钟 token 上限（input+output+cache_creation，不含 cache_read）；0 表示不限制。';
COMMENT ON COLUMN api_keys.overflow_group_id IS '满载溢出目标分组；NULL 表示不溢出；与 Key 分组同平台且不等于自身。';
