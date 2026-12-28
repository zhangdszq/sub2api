package service

import (
	"bytes"
	"encoding/json"
	"errors"
	"github.com/gin-gonic/gin"
	"io"
	"mime"
	"mime/multipart"
	"strings"
)

// Only these pre-registered routes may enter the non-generative scheduler.
func AzureExtension(path string) string {
	switch path {
	case "/v1/embeddings":
		return "embeddings"
	case "/v1/audio/speech", "/v1/audio/transcriptions", "/v1/audio/translations", "/v1/moderations", "/v1/rerank", "/v1/realtime":
		return "azure:" + strings.ReplaceAll(strings.TrimPrefix(path, "/v1/"), "/", "_")
	}
	return "embeddings"
}

type azureFile struct {
	filename string
	data     []byte
}

func AzureAudioInput(c *gin.Context, b []byte) ([]byte, error) {
	_, fields, e := mime.ParseMediaType(c.GetHeader("Content-Type"))
	if e != nil || fields["boundary"] == "" || len(b) > 32<<20 {
		return nil, errors.New("invalid audio form")
	}
	r := multipart.NewReader(bytes.NewReader(b), fields["boundary"])
	values := map[string]string{}
	found := false
	for {
		part, err := r.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		data, err := io.ReadAll(part)
		if err != nil {
			return nil, err
		}
		k := part.FormName()
		switch k {
		case "file":
			if found || len(data) == 0 || part.FileName() == "" || strings.ContainsAny(part.FileName(), "\r\n") {
				return nil, errors.New("invalid audio file")
			}
			found = true
			c.Set("azure_audio_file", azureFile{part.FileName(), data})
		case "model", "language", "prompt", "temperature", "response_format":
			if _, dup := values[k]; dup || len(data) > 16384 {
				return nil, errors.New("invalid audio parameter")
			}
			values[k] = string(data)
		default:
			return nil, errors.New("unknown audio parameter")
		}
	}
	if !found {
		return nil, errors.New("missing audio file")
	}
	return json.Marshal(values)
}
func azureAudioForm(c *gin.Context, b []byte) ([]byte, string, error) {
	var params map[string]string
	if err := json.Unmarshal(b, &params); err != nil {
		return nil, "", err
	}
	raw, _ := c.Get("azure_audio_file")
	file, ok := raw.(azureFile)
	if !ok {
		return nil, "", errors.New("missing audio file")
	}
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	for k, v := range params {
		if err := w.WriteField(k, v); err != nil {
			return nil, "", err
		}
	}
	part, err := w.CreateFormFile("file", file.filename)
	if err != nil {
		return nil, "", err
	}
	if _, err = part.Write(file.data); err != nil {
		return nil, "", err
	}
	if err = w.Close(); err != nil {
		return nil, "", err
	}
	return buf.Bytes(), w.FormDataContentType(), nil
}
