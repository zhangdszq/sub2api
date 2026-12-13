// Package slsstore writes encrypted gateway replay records to the Singapore Logstore.
package slsstore

import (
	"errors"
	"fmt"
	"net/http"
	"os"
	"time"

	sls "github.com/aliyun/aliyun-log-go-sdk"
	"github.com/aliyun/credentials-go/credentials"
)

const (
	Project  = "anytoken"
	Logstore = "conversation-replay"
	endpoint = "https://ap-southeast-1-intranet.log.aliyuncs.com"
	// SLS limits a single field value to 1 MB. Keep a margin for transport.
	chunkSize = 512 << 10
	maxChunks = 8
)

type instanceRole struct{ provider credentials.Credential }

func (r instanceRole) GetCredentials() (sls.Credentials, error) {
	c, err := r.provider.GetCredential()
	if err != nil || c == nil || c.AccessKeyId == nil || c.AccessKeySecret == nil || c.SecurityToken == nil {
		return sls.Credentials{}, errors.New("SLS instance role unavailable")
	}
	return sls.Credentials{AccessKeyID: *c.AccessKeyId, AccessKeySecret: *c.AccessKeySecret, SecurityToken: *c.SecurityToken}, nil
}

func replayCredentials() (sls.CredentialsProvider, error) {
	role := os.Getenv("ANYTOKEN_REPLAY_SLS_ROLE")
	id, idSet := os.LookupEnv("ANYTOKEN_REPLAY_SLS_ACCESS_KEY_ID")
	secret, secretSet := os.LookupEnv("ANYTOKEN_REPLAY_SLS_ACCESS_KEY_SECRET")
	if role == "" && (idSet || secretSet) {
		if id == "" || secret == "" {
			return nil, errors.New("both replay SLS AccessKey fields must be set")
		}
		return sls.NewStaticCredentialsProvider(id, secret, ""), nil
	}
	config := (&credentials.Config{}).SetType("ecs_ram_role").SetDisableIMDSv1(true).SetConnectTimeout(1000)
	if role != "" {
		config.SetRoleName(role)
	}
	provider, err := credentials.NewCredential(config)
	if err != nil {
		return nil, err
	}
	return instanceRole{provider}, nil
}

func NewClient() (sls.ClientInterface, error) {
	provider, err := replayCredentials()
	if err != nil {
		return nil, err
	}
	client := sls.CreateNormalInterfaceV2(endpoint, provider)
	client.SetHTTPClient(&http.Client{Timeout: 3 * time.Second})
	client.SetRetryTimeout(3 * time.Second)
	return client, nil
}

func Put(client sls.ClientInterface, started time.Time, fields map[string]string) error {
	fields, err := chunkFields(fields)
	if err != nil {
		return err
	}
	stamp := uint32(started.Unix())
	entry := &sls.Log{Time: &stamp}
	for k, v := range fields {
		entry.Contents = append(entry.Contents, &sls.LogContent{Key: &k, Value: &v})
	}
	// SLS indexes the topic as an exact field. This also lets the admin API
	// resolve its existing UUID detail URLs without indexing the ciphertext.
	topic := fields["replay_id"]
	return client.PutLogs(Project, Logstore, &sls.LogGroup{Topic: &topic, Logs: []*sls.Log{entry}})
}

// Keep old-format small records readable while storing larger ciphertext in
// bounded fields. A single LogGroup remains the atomic unit of publication.
func chunkFields(fields map[string]string) (map[string]string, error) {
	data := fields["data"]
	if len(data) <= chunkSize {
		return fields, nil
	}
	count := (len(data) + chunkSize - 1) / chunkSize
	if count > maxChunks {
		return nil, errors.New("encrypted replay exceeds SLS record limit")
	}
	out := make(map[string]string, len(fields)+count)
	for k, v := range fields {
		if k != "data" {
			out[k] = v
		}
	}
	out["data_parts"] = fmt.Sprint(count)
	for i := 0; i < count; i++ {
		start := i * chunkSize
		end := min(start+chunkSize, len(data))
		out[fmt.Sprintf("data_%03d", i)] = data[start:end]
	}
	return out, nil
}
