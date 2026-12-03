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

package groups_test

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/unikorn-cloud/core/pkg/constants"
	unikornv1 "github.com/unikorn-cloud/identity/pkg/apis/unikorn/v1alpha1"
	"github.com/unikorn-cloud/identity/pkg/cachetest"
	handlercommon "github.com/unikorn-cloud/identity/pkg/handler/common"
	"github.com/unikorn-cloud/identity/pkg/handler/groups"
	"github.com/unikorn-cloud/identity/pkg/ids"
	"github.com/unikorn-cloud/identity/pkg/openapi"
	"github.com/unikorn-cloud/identity/pkg/userdb"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"sigs.k8s.io/controller-runtime/pkg/client"
)

const (
	benchUsers         = 20000
	benchOrgUsers      = 50
	benchSubjects      = 20
	benchSubjectFormat = "member-%d@example.com"
)

// BenchmarkGroupSave measures the CPU and allocations of one group save at the
// shape of a large estate: 20,000 Users in the cache, 50 OrganizationUsers in the
// organization, 20 members at our own issuer.  It is in-process only: the live
// client is a fake, so it does not price the API server transfer the save used
// to pay (see the README's "Subject Matching" section).  The cache costs what
// the informer cache costs (see cachetest).
func BenchmarkGroupSave(b *testing.B) {
	cached := make([]client.Object, 0, benchUsers)

	for i := range benchUsers {
		subject := fmt.Sprintf(benchSubjectFormat, i)
		cached = append(cached, testUser(unikornv1.GlobalUserName(subject), subject))
	}

	cache, err := cachetest.NewReader(cached, userdb.Indexes()...)
	require.NoError(b, err)

	live := setupTestClient(b)

	for i := range benchOrgUsers {
		name := unikornv1.GlobalUserName(fmt.Sprintf(benchSubjectFormat, i))
		require.NoError(b, live.Create(b.Context(), testOrgUser(fmt.Sprintf("orguser-%d", i), name)))
	}

	group := &unikornv1.Group{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: testOrgNS,
			Name:      groupTestID,
			Labels:    map[string]string{constants.OrganizationLabel: testOrgID},
		},
	}
	require.NoError(b, live.Create(b.Context(), group))

	subjects := make([]openapi.Subject, 0, benchSubjects)

	for i := range benchSubjects {
		subjects = append(subjects, ownSubject(fmt.Sprintf(benchSubjectFormat, i)))
	}

	issuer := handlercommon.IssuerValue{URL: testIssuerURL, Hostname: testIssuerHost}
	groupsClient := groups.New(live, testNamespace, issuer, userdb.NewUserDatabase(cache, testNamespace))
	request := makeGroupUpdateRequest(&subjects, nil)
	organizationID := ids.MustParseOrganizationID(testOrgID)
	ctx := newContext(b)

	b.ReportAllocs()
	b.ResetTimer()

	for range b.N {
		if err := groupsClient.Update(ctx, organizationID, groupTestID, request); err != nil {
			b.Fatal(err)
		}
	}
}
