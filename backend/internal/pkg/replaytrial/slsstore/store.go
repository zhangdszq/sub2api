// Package slsstore writes encrypted gateway replay records to the Singapore Logstore.
package slsstore

import (
	"errors"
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
