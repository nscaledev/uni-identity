/*
Copyright 2026 Nscale.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package api

import (
	"time"

	coreconfig "github.com/unikorn-cloud/core/pkg/testing/config"
)

// TestConfig extends the base config with Identity-specific fields.
type TestConfig struct {
	coreconfig.BaseConfig
	AdminToken           string
	UserToken            string
	AuditToken           string
	PlatformAdminToken   string
	BindingAdminToken    string
	PlatformReaderToken  string
	PlatformReaderRoleID string
	OrgID                string
	ProjectID            string
	AdminGroupID         string
	UserGroupID          string
	UserID               string
	UserSubjectEmail     string
	UserSAID             string
	UnauthorisedOrgID    string
	ServiceAccountToken  string
	SubjectSuffix        string
	// ACLCacheTimeout is how long each server replica caches an ACL for reads,
	// so how long a permission change can take to reach every replica for a
	// read. A write is never served a cached ACL.
	ACLCacheTimeout time.Duration
}

// LoadTestConfig loads configuration from environment variables and .env files using viper.
// Returns an error if required configuration values are missing.
func LoadTestConfig() (*TestConfig, error) {
	// Set up viper with config paths and defaults
	defaults := map[string]interface{}{
		"REQUEST_TIMEOUT":  "30s",
		"TEST_TIMEOUT":     "20m",
		"SKIP_INTEGRATION": false,
		"DEBUG_LOGGING":    false,
		"LOG_REQUESTS":     false,
		"LOG_RESPONSES":    false,
	}

	// .env is located in test/ directory
	// Tests are run via: make test-api (from project root)
	// This resolves to ../../.env from test/api/suites/ (where ginkgo executes)
	configPaths := []string{
		"../..",
	}

	v, err := coreconfig.SetupViper(".env", configPaths, defaults)
	if err != nil {
		return nil, err
	}

	config := &TestConfig{
		BaseConfig: coreconfig.BaseConfig{
			BaseURL:         v.GetString("IDENTITY_BASE_URL"),
			AuthToken:       firstNonEmpty(v.GetString("API_AUTH_TOKEN"), v.GetString("ADMIN_AUTH_TOKEN")),
			RequestTimeout:  coreconfig.GetDurationFromViper(v, "REQUEST_TIMEOUT", 30*time.Second),
			TestTimeout:     coreconfig.GetDurationFromViper(v, "TEST_TIMEOUT", 20*time.Minute),
			SkipIntegration: v.GetBool("SKIP_INTEGRATION"),
			DebugLogging:    v.GetBool("DEBUG_LOGGING"),
			LogRequests:     v.GetBool("LOG_REQUESTS"),
			LogResponses:    v.GetBool("LOG_RESPONSES"),
		},
		AdminToken:           firstNonEmpty(v.GetString("ADMIN_AUTH_TOKEN"), v.GetString("API_AUTH_TOKEN")),
		UserToken:            v.GetString("USER_AUTH_TOKEN"),
		AuditToken:           v.GetString("AUDIT_AUTH_TOKEN"),
		PlatformAdminToken:   v.GetString("PLATFORM_ADMIN_AUTH_TOKEN"),
		BindingAdminToken:    v.GetString("BINDING_ADMIN_AUTH_TOKEN"),
		PlatformReaderToken:  v.GetString("PLATFORM_READER_AUTH_TOKEN"),
		PlatformReaderRoleID: v.GetString("TEST_PLATFORM_READER_ROLE_ID"),
		OrgID:                v.GetString("TEST_ORG_ID"),
		ProjectID:            v.GetString("TEST_PROJECT_ID"),
		AdminGroupID:         v.GetString("TEST_ADMIN_GROUP_ID"),
		UserGroupID:          v.GetString("TEST_USER_GROUP_ID"),
		UserID:               v.GetString("TEST_USER_ID"),
		UserSubjectEmail:     v.GetString("TEST_USER_SUBJECT_EMAIL"),
		UserSAID:             v.GetString("TEST_USER_SA_ID"),
		UnauthorisedOrgID:    v.GetString("UNAUTHORISED_ORG_ID"),
		ServiceAccountToken:  v.GetString("SERVICE_ACCOUNT_TOKEN"),
		SubjectSuffix:        v.GetString("TEST_SUBJECT_SUFFIX"),
		// Defaults to the server's own default for --acl-cache-timeout.
		ACLCacheTimeout: coreconfig.GetDurationFromViper(v, "ACL_CACHE_TIMEOUT", time.Minute),
	}

	// Validate required fields
	required := map[string]string{
		"IDENTITY_BASE_URL": config.BaseURL,
		"TEST_ORG_ID":       config.OrgID,
		"TEST_PROJECT_ID":   config.ProjectID,
		// Identity reuses the global user for a known subject and never deletes one, so a fixed
		// suffix keeps a deployed environment's user count flat; kind runs pass a random one.
		"TEST_SUBJECT_SUFFIX": config.SubjectSuffix,
	}

	if err := coreconfig.ValidateRequiredFields(required); err != nil {
		return nil, err
	}

	return config, nil
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}

	return ""
}
