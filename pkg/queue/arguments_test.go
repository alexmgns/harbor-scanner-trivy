package queue

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/aquasecurity/harbor-scanner-trivy/pkg/harbor"
)

func TestQueuePreservesCustomArguments(t *testing.T) {
	original := Job{
		Args: Args{
			ScanRequest: &harbor.ScanRequest{
				TrivyArguments: []string{"--format", "cyclonedx", "--ignorefile", "/a b"},
			},
		},
	}
	data, err := json.Marshal(original)
	require.NoError(t, err)
	var restored Job
	require.NoError(t, json.Unmarshal(data, &restored))
	require.Equal(t, original.Args.ScanRequest.TrivyArguments, restored.Args.ScanRequest.TrivyArguments)
}
