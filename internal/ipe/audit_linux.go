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
	"strings"

	"golang.org/x/sys/unix"
)

// InAuditMode reports whether an active Linux IPE policy is in audit mode.
// An unavailable or unreadable policy state does not permit audit fallback.
func InAuditMode() bool {
	const root = "/sys/kernel/security/ipe"
	var st unix.Statfs_t
	return unix.Statfs(root, &st) == nil && st.Type == unix.SECURITYFS_MAGIC && inAuditMode(root)
}

// inAuditMode requires an active policy and an enforce value of 0.
func inAuditMode(root string) bool {
	policies := filepath.Join(root, "policies")
	entries, err := os.ReadDir(policies)
	if err != nil {
		return false
	}
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		active, err := os.ReadFile(filepath.Join(policies, entry.Name(), "active"))
		if err == nil && strings.TrimSpace(string(active)) == "1" {
			enforce, err := os.ReadFile(filepath.Join(root, "enforce"))
			return err == nil && strings.TrimSpace(string(enforce)) == "0"
		}
	}
	return false
}
