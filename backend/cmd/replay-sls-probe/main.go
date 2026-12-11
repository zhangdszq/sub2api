// Writes a single synthetic record using the same credentials and transport as the gateway.
package main

import (
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/pkg/replaytrial/slsstore"
	sls "github.com/aliyun/aliyun-log-go-sdk"
	"github.com/google/uuid"
)

func main() {
	client, err := slsstore.NewClient()
	id := "probe-" + uuid.NewString()
	if err == nil {
		err = slsstore.Put(client, time.Now(), map[string]string{"trace_id": id, "kind": "connectivity-test"})
	}
	if err != nil {
		var serviceErr *sls.Error
		if errors.As(err, &serviceErr) {
			fmt.Fprintf(os.Stderr, "SLS probe failed: HTTP %d, code %s, request ID %s\n", serviceErr.HTTPCode, serviceErr.Code, serviceErr.RequestID)
		} else {
			fmt.Fprintln(os.Stderr, "Could not configure the SLS probe")
		}
		os.Exit(1)
	}
	fmt.Println(id)
}
