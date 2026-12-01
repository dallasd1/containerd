// Copyright The containerd Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package ipe

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestInAuditMode(t *testing.T) {
	root := t.TempDir()
	require.False(t, inAuditMode(root))
	policy := filepath.Join(root, "policies", "test-policy")
	require.NoError(t, os.MkdirAll(policy, 0700))
	active := filepath.Join(policy, "active")
	enforce := filepath.Join(root, "enforce")
	require.NoError(t, os.WriteFile(active, []byte("1\n"), 0600))
	require.False(t, inAuditMode(root), "missing enforce state")
	require.NoError(t, os.WriteFile(enforce, []byte("1\n"), 0600))
	require.False(t, inAuditMode(root), "enforcing")
	require.NoError(t, os.WriteFile(enforce, []byte("unknown\n"), 0600))
	require.False(t, inAuditMode(root), "unrecognized enforce state")
	require.NoError(t, os.WriteFile(enforce, []byte("0\n"), 0600))
	require.True(t, inAuditMode(root))
	require.NoError(t, os.WriteFile(active, []byte("0\n"), 0600))
	require.False(t, inAuditMode(root), "audit setting without an active policy")
}
