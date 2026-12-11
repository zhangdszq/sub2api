// Writes a single synthetic record using the same credentials and transport as the gateway.
package main

import (
	"fmt"
	"os"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/pkg/replaytrial/slsstore"
	"github.com/google/uuid"
)

func main() {
	client, err := slsstore.NewClient()
	id := "probe-" + uuid.NewString()
	if err == nil {
		err = slsstore.Put(client, time.Now(), map[string]string{"trace_id": id, "kind": "connectivity-test"})
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "SLS probe write failed:", err)
		os.Exit(1)
	}
	fmt.Println(id)
}
