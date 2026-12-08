package workflow

// Loaded through a Go overlay in the pinned gh-aw checkout. Run the real
// builders on one enabled, otherwise default handler at a time.
import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
)

func TestAgenticJobAppPermissions(t *testing.T) {
	result := map[string]map[PermissionScope]PermissionLevel{}
	for _, name := range strings.Fields(os.Getenv("AGENTIC_JOB_PERMISSION_HANDLERS")) {
		handler, ok := getSafeOutputHandlerByKey(strings.ReplaceAll(name, "_", "-"))
		if !ok || handler.PermissionBuilder == nil || handler.NewConfig == nil {
			t.Fatalf("no permission builder for %s", name)
		}
		config := &SafeOutputsConfig{}
		if !setSafeOutputField(config, handler.StructField, handler.NewConfig()) {
			t.Fatalf("could not enable %s", name)
		}
		permissions := handler.PermissionBuilder(config)
		if permissions == nil || permissions.shorthand != "" || permissions.hasAll {
			t.Fatalf("%s did not return explicit permissions", name)
		}
		result[name] = permissions.permissions
	}
	encoded, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Printf("AGENTIC_JOB_PERMISSIONS=%s\n", encoded)
}
