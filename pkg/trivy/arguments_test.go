package trivy

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/aquasecurity/harbor-scanner-trivy/pkg/etc"
	"github.com/aquasecurity/harbor-scanner-trivy/pkg/ext"
)

func TestCustomArgumentsCommand(t *testing.T) {
	ambassador := &ext.MockAmbassador{}
	ambassador.On("LookPath", "trivy").Return("/usr/local/bin/trivy", nil)
	ambassador.On("Environ").Return([]string{})
	w := &wrapper{config: etc.Trivy{Timeout: time.Minute}, ambassador: ambassador}
	target := ScanTarget{kind: TargetImage, ref: ImageRef{Name: "registry/image@sha256:abc", Auth: NoAuth{}}}
	base, err := w.prepareScanCmd(target, "/managed/report.json", ScanOption{Format: FormatSPDX})
	require.NoError(t, err)
	got, err := w.prepareScanCmd(target, "/managed/report.json", ScanOption{
		Format:    FormatSPDX,
		Arguments: []string{"--format", "cyclonedx", "--ignorefile", "/a b"},
	})
	require.NoError(t, err)
	expected := append([]string{}, base.Args[:len(base.Args)-1]...)
	expected = append(expected,
		"--format", "cyclonedx", "--ignorefile", "/a b", "--output", "/managed/report.json", target.ref.Name,
	)
	require.Equal(t, expected, got.Args)
	require.Equal(t, base.Env, got.Env)
	// Even a combined short flag cannot redirect the managed report file.
	got, err = w.prepareScanCmd(target, "/managed/report.json", ScanOption{
		Format:    FormatSPDX,
		Arguments: []string{"-qo/tmp/other"},
	})
	require.NoError(t, err)
	require.Equal(t,
		[]string{"--output", "/managed/report.json", target.ref.Name},
		got.Args[len(got.Args)-3:],
	)
}

func TestCustomArgumentsValidation(t *testing.T) {
	for _, args := range [][]string{
		{"--output", "/tmp/a"},
		{"--output=/tmp/a"},
		{"-oa"},
		{"--"},
		{"--format\x00json"},
	} {
		require.Error(t, ValidateArguments(args))
	}
	require.NoError(t, ValidateArguments([]string{"--format=cyclonedx", "--new-flag", "$(literal)"}))
}
