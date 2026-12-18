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

// Package ssoattach decides which organizations a customer SSO connection
// serves.  Evaluate is the only implementation of that rule.
package ssoattach

import (
	"maps"
	"slices"

	"github.com/unikorn-cloud/core/pkg/constants"
	unikornv1 "github.com/unikorn-cloud/identity/pkg/apis/unikorn/v1alpha1"
)

// Organization is an organization that a connection serves, with the state of
// its own SSO record.
type Organization struct {
	// ID is the organization ID.
	ID string
	// State is the state of the SSO record of the organization.
	State unikornv1.OrganizationSSOState
}

// Result is the reach of one connection.
type Result struct {
	// On is true while the record of the owner names the connection with a
	// state other than none.
	On bool
	// Served lists the organizations that the connection serves: the owner
	// first, then each attached organization in ID order.  It is nil when On
	// is false.
	Served []Organization
	// Unconsented lists, in ID order, each organization other than the owner
	// whose record names the connection with a state other than none and that
	// the record of the owner does not list.  The caller logs them.
	Unconsented []string
}

// Evaluate decides which organizations connectionID serves.  The caller gives
// the owner organization: Evaluate never takes it from a record.  The
// organization of a record is its organization label.  A record with no label
// counts for no organization, and an organization with more than one record
// counts as having none.
func Evaluate(ownerOrganizationID, connectionID string, records []unikornv1.OrganizationSSO) Result {
	byOrganization := byOrganizationID(records)
	owner := only(byOrganization[ownerOrganizationID])

	var (
		result    Result
		consented []string
	)

	if owner != nil {
		consented = owner.Spec.SharedWithOrganizationIDs
	}

	if names(owner, connectionID) {
		result.On = true
		result.Served = []Organization{{ID: ownerOrganizationID, State: owner.Spec.State}}
	}

	for _, id := range slices.Sorted(maps.Keys(byOrganization)) {
		record := only(byOrganization[id])

		if id == ownerOrganizationID || !names(record, connectionID) {
			continue
		}

		switch {
		case !slices.Contains(consented, id):
			result.Unconsented = append(result.Unconsented, id)
		case result.On:
			result.Served = append(result.Served, Organization{ID: id, State: record.Spec.State})
		}
	}

	return result
}

// byOrganizationID groups the records by their organization label.  A record
// with no label is left out.
func byOrganizationID(records []unikornv1.OrganizationSSO) map[string][]*unikornv1.OrganizationSSO {
	out := map[string][]*unikornv1.OrganizationSSO{}

	for i := range records {
		id := records[i].Labels[constants.OrganizationLabel]
		if id == "" {
			continue
		}

		out[id] = append(out[id], &records[i])
	}

	return out
}

// only returns the one record of an organization, or nil when it has none or
// more than one.
func only(records []*unikornv1.OrganizationSSO) *unikornv1.OrganizationSSO {
	if len(records) != 1 {
		return nil
	}

	return records[0]
}

// names is true when the record names the connection by its ID with a state
// other than none.  It never reads the connection name.
func names(record *unikornv1.OrganizationSSO, connectionID string) bool {
	return record != nil &&
		connectionID != "" &&
		record.Spec.State != unikornv1.OrganizationSSOStateNone &&
		record.Spec.ConnectionID != nil &&
		*record.Spec.ConnectionID == connectionID
}
