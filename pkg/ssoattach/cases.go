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

package ssoattach

import (
	"github.com/unikorn-cloud/core/pkg/constants"
	unikornv1 "github.com/unikorn-cloud/identity/pkg/apis/unikorn/v1alpha1"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// Case is one case of the rule: the inputs of Evaluate and its result.  An
// importer drives its own tests with Cases, so every caller checks the same
// rule.
type Case struct {
	// Name says what the case shows.
	Name string
	// Owner is the owner organization that the caller gives.
	Owner string
	// Connection is the connection ID that the caller gives.
	Connection string
	// Records are the SSO records that the caller lists.
	Records []unikornv1.OrganizationSSO
	// Want is the result of Evaluate.
	Want Result
}

// The organizations and connections of the cases.  The IDs sort as
// CaseOwner < CaseAttached < CaseSecond < CaseOther.
const (
	CaseOwner    = "10000000-0000-4000-8000-000000000001"
	CaseAttached = "20000000-0000-4000-8000-000000000002"
	CaseSecond   = "30000000-0000-4000-8000-000000000003"
	CaseOther    = "40000000-0000-4000-8000-000000000004"

	CaseConnection      = "con_owner"
	CaseOtherConnection = "con_other"
)

// caseRecord is the record of an organization with its organization label.
func caseRecord(organizationID string, state unikornv1.OrganizationSSOState, connectionID string, shared ...string) unikornv1.OrganizationSSO {
	record := unikornv1.OrganizationSSO{
		ObjectMeta: metav1.ObjectMeta{
			Labels: map[string]string{constants.OrganizationLabel: organizationID},
		},
		Spec: unikornv1.OrganizationSSOSpec{
			State:                     state,
			SharedWithOrganizationIDs: shared,
		},
	}

	if connectionID != "" {
		record.Spec.ConnectionID = &connectionID
	}

	return record
}

// unlabelled is a record with no organization label.
func unlabelled(record unikornv1.OrganizationSSO) unikornv1.OrganizationSSO {
	record.Labels = nil

	return record
}

// named is a record with a connection name.
func named(record unikornv1.OrganizationSSO, name string) unikornv1.OrganizationSSO {
	record.Spec.ConnectionName = &name

	return record
}

// emptyConnection is a record whose connection ID is set and empty.
func emptyConnection(record unikornv1.OrganizationSSO) unikornv1.OrganizationSSO {
	empty := ""
	record.Spec.ConnectionID = &empty

	return record
}

const (
	none     = unikornv1.OrganizationSSOStateNone
	trial    = unikornv1.OrganizationSSOStateTrial
	enabled  = unikornv1.OrganizationSSOStateEnabled
	enforced = unikornv1.OrganizationSSOStateEnforced
)

// Cases returns the table of cases of the rule.  Each call builds a new table,
// so a test that changes its copy changes no other test.
func Cases() []Case {
	return []Case{
		{
			Name:       "When only the owner record names the connection it serves the owner",
			Owner:      CaseOwner,
			Connection: CaseConnection,
			Records:    []unikornv1.OrganizationSSO{caseRecord(CaseOwner, trial, CaseConnection)},
			Want:       Result{On: true, Served: []Organization{{ID: CaseOwner, State: trial}}},
		},
		{
			Name:       "When the owner lists organizations whose records name the connection it serves them in ID order",
			Owner:      CaseOwner,
			Connection: CaseConnection,
			Records: []unikornv1.OrganizationSSO{
				caseRecord(CaseSecond, enforced, CaseConnection),
				caseRecord(CaseOwner, enabled, CaseConnection, CaseSecond, CaseAttached),
				caseRecord(CaseAttached, trial, CaseConnection),
			},
			Want: Result{On: true, Served: []Organization{{ID: CaseOwner, State: enabled}, {ID: CaseAttached, State: trial}, {ID: CaseSecond, State: enforced}}},
		},
		{
			Name:       "When a record names the connection without the consent of the owner it is not served and is named",
			Owner:      CaseOwner,
			Connection: CaseConnection,
			Records: []unikornv1.OrganizationSSO{
				caseRecord(CaseOwner, trial, CaseConnection),
				caseRecord(CaseAttached, trial, CaseConnection),
			},
			Want: Result{On: true, Served: []Organization{{ID: CaseOwner, State: trial}}, Unconsented: []string{CaseAttached}},
		},
		{
			Name:       "When a listed organization has the state none it is not served",
			Owner:      CaseOwner,
			Connection: CaseConnection,
			Records: []unikornv1.OrganizationSSO{
				caseRecord(CaseOwner, trial, CaseConnection, CaseAttached),
				caseRecord(CaseAttached, none, CaseConnection),
			},
			Want: Result{On: true, Served: []Organization{{ID: CaseOwner, State: trial}}},
		},
		{
			Name:       "When a listed organization names another connection it is not served",
			Owner:      CaseOwner,
			Connection: CaseConnection,
			Records: []unikornv1.OrganizationSSO{
				caseRecord(CaseOwner, trial, CaseConnection, CaseAttached),
				caseRecord(CaseAttached, trial, CaseOtherConnection),
			},
			Want: Result{On: true, Served: []Organization{{ID: CaseOwner, State: trial}}},
		},
		{
			Name:       "When a listed organization has no record it is not served",
			Owner:      CaseOwner,
			Connection: CaseConnection,
			Records:    []unikornv1.OrganizationSSO{caseRecord(CaseOwner, trial, CaseConnection, CaseAttached)},
			Want:       Result{On: true, Served: []Organization{{ID: CaseOwner, State: trial}}},
		},
		{
			Name:       "When the owner has the state none the connection is off for every organization",
			Owner:      CaseOwner,
			Connection: CaseConnection,
			Records: []unikornv1.OrganizationSSO{
				caseRecord(CaseOwner, none, CaseConnection, CaseAttached),
				caseRecord(CaseAttached, trial, CaseConnection),
			},
			Want: Result{},
		},
		{
			Name:       "When the owner has no record the connection is off and every attached record is unconsented",
			Owner:      CaseOwner,
			Connection: CaseConnection,
			Records: []unikornv1.OrganizationSSO{
				caseRecord(CaseAttached, trial, CaseConnection, CaseOwner),
				caseRecord(CaseSecond, enabled, CaseConnection),
			},
			Want: Result{Unconsented: []string{CaseAttached, CaseSecond}},
		},
		{
			Name:       "When the owner record names another connection the connection is off",
			Owner:      CaseOwner,
			Connection: CaseConnection,
			Records: []unikornv1.OrganizationSSO{
				caseRecord(CaseOwner, trial, CaseOtherConnection, CaseAttached),
				caseRecord(CaseAttached, trial, CaseConnection),
			},
			Want: Result{},
		},
		{
			Name:       "When the caller gives another owner the rule follows the caller and not the records",
			Owner:      CaseAttached,
			Connection: CaseConnection,
			Records: []unikornv1.OrganizationSSO{
				caseRecord(CaseOwner, trial, CaseConnection, CaseAttached),
				caseRecord(CaseAttached, enabled, CaseConnection),
			},
			Want: Result{On: true, Served: []Organization{{ID: CaseAttached, State: enabled}}, Unconsented: []string{CaseOwner}},
		},
		{
			Name:       "When the caller gives the connection name the connection is off because no rule reads the name",
			Owner:      CaseOwner,
			Connection: "corp",
			Records:    []unikornv1.OrganizationSSO{named(caseRecord(CaseOwner, trial, CaseConnection), "corp")},
			Want:       Result{},
		},
		{
			Name:       "When the connection ID is empty the connection is off",
			Owner:      CaseOwner,
			Connection: "",
			Records:    []unikornv1.OrganizationSSO{emptyConnection(caseRecord(CaseOwner, trial, CaseConnection))},
			Want:       Result{},
		},
		{
			Name:       "When the owner lists itself it is served once",
			Owner:      CaseOwner,
			Connection: CaseConnection,
			Records:    []unikornv1.OrganizationSSO{caseRecord(CaseOwner, trial, CaseConnection, CaseOwner)},
			Want:       Result{On: true, Served: []Organization{{ID: CaseOwner, State: trial}}},
		},
		{
			Name:       "When a record has no organization label it counts for no organization",
			Owner:      CaseOwner,
			Connection: CaseConnection,
			Records: []unikornv1.OrganizationSSO{
				caseRecord(CaseOwner, trial, CaseConnection, CaseAttached),
				unlabelled(caseRecord(CaseAttached, trial, CaseConnection)),
			},
			Want: Result{On: true, Served: []Organization{{ID: CaseOwner, State: trial}}},
		},
		{
			Name:       "When the owner has two records the connection is off and the attached record is unconsented",
			Owner:      CaseOwner,
			Connection: CaseConnection,
			Records: []unikornv1.OrganizationSSO{
				caseRecord(CaseOwner, trial, CaseConnection, CaseAttached),
				caseRecord(CaseOwner, enabled, CaseConnection),
				caseRecord(CaseAttached, trial, CaseConnection),
			},
			Want: Result{Unconsented: []string{CaseAttached}},
		},
		{
			Name:       "When an organization other than the owner has two records it is neither served nor named",
			Owner:      CaseOwner,
			Connection: CaseConnection,
			Records: []unikornv1.OrganizationSSO{
				caseRecord(CaseOwner, trial, CaseConnection, CaseAttached),
				caseRecord(CaseAttached, trial, CaseConnection),
				caseRecord(CaseAttached, enabled, CaseConnection),
				caseRecord(CaseOther, trial, CaseOtherConnection),
			},
			Want: Result{On: true, Served: []Organization{{ID: CaseOwner, State: trial}}},
		},
	}
}
