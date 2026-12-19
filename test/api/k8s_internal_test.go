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
	"context"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"

	unikornv1 "github.com/unikorn-cloud/identity/pkg/apis/unikorn/v1alpha1"

	kerrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"

	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

func ssoScheme(t *testing.T) *runtime.Scheme {
	t.Helper()

	scheme := runtime.NewScheme()
	require.NoError(t, unikornv1.AddToScheme(scheme))

	return scheme
}

func ssoRecord(name, connectionID string) *unikornv1.OrganizationSSO {
	return &unikornv1.OrganizationSSO{
		ObjectMeta: metav1.ObjectMeta{Namespace: "org-ns", Name: name},
		Spec: unikornv1.OrganizationSSOSpec{
			State:        unikornv1.OrganizationSSOStateTrial,
			ConnectionID: &connectionID,
		},
	}
}

// The SSO suite must not touch a record that it did not make, so the claim
// refuses such a record, names it and gives no cleanup.  A record of the same
// name in another namespace belongs to another organization and must not block
// the run.
func TestClaimOrganizationSSORefusesAPresentRecord(t *testing.T) {
	t.Parallel()

	cli := fake.NewClientBuilder().WithScheme(ssoScheme(t)).WithObjects(ssoRecord("sso-present", "con_A1b2C3d4E5f6G7h8")).Build()

	cleanup, err := ClaimOrganizationSSO(t.Context(), cli, "org-ns", "sso-present")
	require.ErrorIs(t, err, ErrOrganizationSSOExists)
	require.ErrorContains(t, err, "org-ns/sso-present")
	require.Nil(t, cleanup)

	cleanup, err = ClaimOrganizationSSO(t.Context(), cli, "other-ns", "sso-present")
	require.NoError(t, err)
	require.NotNil(t, cleanup)
}

// A record that the suite made is a leftover of an earlier run that stopped
// before its cleanup.  The claim removes it, so the next run can start.
func TestClaimOrganizationSSORemovesARecordThatTheSuiteMade(t *testing.T) {
	t.Parallel()

	cli := fake.NewClientBuilder().WithScheme(ssoScheme(t)).WithObjects(ssoRecord("sso", TestConnectionIDPrefix+"run-20261215-120000-0a1b2c3d")).Build()

	cleanup, err := ClaimOrganizationSSO(t.Context(), cli, "org-ns", "sso")
	require.NoError(t, err)
	require.NotNil(t, cleanup)

	err = cli.Get(t.Context(), client.ObjectKey{Namespace: "org-ns", Name: "sso"}, &unikornv1.OrganizationSSO{})
	require.True(t, kerrors.IsNotFound(err), "a leftover of the suite must go")
}

// A leftover that changes between the claim read and the claim delete is no
// longer the record that the claim checked, so it must stay.
func TestClaimOrganizationSSOKeepsALeftoverChangedAfterTheRead(t *testing.T) {
	t.Parallel()

	var armed atomic.Bool

	cli := fake.NewClientBuilder().WithScheme(ssoScheme(t)).WithObjects(ssoRecord("sso", TestConnectionIDPrefix+"run-20261215-120000-0a1b2c3d")).WithInterceptorFuncs(interceptor.Funcs{
		Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			if err := c.Get(ctx, key, obj, opts...); err != nil {
				return err
			}

			if !armed.Load() {
				return nil
			}

			stored := &unikornv1.OrganizationSSO{}
			if err := c.Get(ctx, key, stored); err != nil {
				return err
			}

			foreign := "con_A1b2C3d4E5f6G7h8"
			stored.Spec.ConnectionID = &foreign

			return c.Update(ctx, stored)
		},
	}).Build()
	key := client.ObjectKey{Namespace: "org-ns", Name: "sso"}

	armed.Store(true)

	cleanup, err := ClaimOrganizationSSO(t.Context(), cli, "org-ns", "sso")
	require.ErrorIs(t, err, ErrOrganizationSSOExists)
	require.Nil(t, cleanup)

	armed.Store(false)

	stored := &unikornv1.OrganizationSSO{}
	require.NoError(t, cli.Get(t.Context(), key, stored), "a record changed after the read must stay")
	require.Equal(t, "con_A1b2C3d4E5f6G7h8", *stored.Spec.ConnectionID)
}

// A leftover that another party deletes between the claim read and the claim
// delete is already gone, so the claim goes on.
func TestClaimOrganizationSSOGoesOnWhenTheLeftoverIsAlreadyGone(t *testing.T) {
	t.Parallel()

	cli := fake.NewClientBuilder().WithScheme(ssoScheme(t)).WithObjects(ssoRecord("sso", TestConnectionIDPrefix+"run-20261215-120000-0a1b2c3d")).WithInterceptorFuncs(interceptor.Funcs{
		Delete: func(ctx context.Context, c client.WithWatch, obj client.Object, _ ...client.DeleteOption) error {
			if err := c.Delete(ctx, obj); err != nil {
				return err
			}

			return kerrors.NewNotFound(schema.GroupResource{Group: unikornv1.SchemeGroupVersion.Group, Resource: "organizationssos"}, obj.GetName())
		},
	}).Build()

	cleanup, err := ClaimOrganizationSSO(t.Context(), cli, "org-ns", "sso")
	require.NoError(t, err)
	require.NotNil(t, cleanup)

	err = cli.Get(t.Context(), client.ObjectKey{Namespace: "org-ns", Name: "sso"}, &unikornv1.OrganizationSSO{})
	require.True(t, kerrors.IsNotFound(err))
}

// A kubeconfig that cannot read the record must stop the spec, not let it run
// as if the record were absent.
func TestClaimOrganizationSSOReturnsReadErrors(t *testing.T) {
	t.Parallel()

	forbidden := kerrors.NewForbidden(schema.GroupResource{Group: "identity.unikorn-cloud.org", Resource: "organizationssos"}, "sso-present", nil)

	cli := fake.NewClientBuilder().WithScheme(ssoScheme(t)).WithInterceptorFuncs(interceptor.Funcs{
		Get: func(_ context.Context, _ client.WithWatch, _ client.ObjectKey, _ client.Object, _ ...client.GetOption) error {
			return forbidden
		},
	}).Build()

	cleanup, err := ClaimOrganizationSSO(t.Context(), cli, "org-ns", "sso-present")
	require.Error(t, err)
	require.NotErrorIs(t, err, ErrOrganizationSSOExists)
	require.True(t, kerrors.IsForbidden(err))
	require.Nil(t, cleanup)
}

// The cleanup removes a record that the suite made, and leaves a record that
// another party created after the claim.
func TestClaimOrganizationSSOCleanupDeletesOnlyTestRecords(t *testing.T) {
	t.Parallel()

	cli := fake.NewClientBuilder().WithScheme(ssoScheme(t)).Build()
	key := client.ObjectKey{Namespace: "org-ns", Name: "sso"}

	cleanup, err := ClaimOrganizationSSO(t.Context(), cli, "org-ns", "sso")
	require.NoError(t, err)
	require.NoError(t, cleanup(), "no record is not an error")

	foreign := ssoRecord("sso", "con_A1b2C3d4E5f6G7h8")
	require.NoError(t, cli.Create(t.Context(), foreign))
	require.NoError(t, cleanup())
	require.NoError(t, cli.Get(t.Context(), key, &unikornv1.OrganizationSSO{}), "a record of another party must stay")

	require.NoError(t, cli.Delete(t.Context(), foreign))
	require.NoError(t, cli.Create(t.Context(), ssoRecord("sso", TestConnectionIDPrefix+"run-20261215-120000-0a1b2c3d")))
	require.NoError(t, cleanup())
	require.True(t, kerrors.IsNotFound(cli.Get(t.Context(), key, &unikornv1.OrganizationSSO{})), "a record that the suite made must go")

	noConnection := &unikornv1.OrganizationSSO{
		ObjectMeta: metav1.ObjectMeta{Namespace: "org-ns", Name: "sso"},
		Spec:       unikornv1.OrganizationSSOSpec{State: unikornv1.OrganizationSSOStateNone},
	}
	require.NoError(t, cli.Create(t.Context(), noConnection))
	require.NoError(t, cleanup())
	require.NoError(t, cli.Get(t.Context(), key, &unikornv1.OrganizationSSO{}), "a record without a connection ID must stay")
}

// A record that changes between the cleanup read and the cleanup delete is no
// longer the record that the cleanup checked, so it must stay.
func TestClaimOrganizationSSOCleanupLeavesARecordChangedAfterTheRead(t *testing.T) {
	t.Parallel()

	var armed atomic.Bool

	cli := fake.NewClientBuilder().WithScheme(ssoScheme(t)).WithInterceptorFuncs(interceptor.Funcs{
		Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			if err := c.Get(ctx, key, obj, opts...); err != nil {
				return err
			}

			if !armed.Load() {
				return nil
			}

			stored := &unikornv1.OrganizationSSO{}
			if err := c.Get(ctx, key, stored); err != nil {
				return err
			}

			foreign := "con_A1b2C3d4E5f6G7h8"
			stored.Spec.ConnectionID = &foreign

			return c.Update(ctx, stored)
		},
	}).Build()
	key := client.ObjectKey{Namespace: "org-ns", Name: "sso"}

	cleanup, err := ClaimOrganizationSSO(t.Context(), cli, "org-ns", "sso")
	require.NoError(t, err)

	require.NoError(t, cli.Create(t.Context(), ssoRecord("sso", TestConnectionIDPrefix+"run-20261215-120000-0a1b2c3d")))

	armed.Store(true)

	require.NoError(t, cleanup())

	armed.Store(false)

	stored := &unikornv1.OrganizationSSO{}
	require.NoError(t, cli.Get(t.Context(), key, stored), "a record changed after the read must stay")
	require.Equal(t, "con_A1b2C3d4E5f6G7h8", *stored.Spec.ConnectionID)
}
