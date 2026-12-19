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
	"crypto/tls"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	unikornv1 "github.com/unikorn-cloud/identity/pkg/apis/unikorn/v1alpha1"

	corev1 "k8s.io/api/core/v1"
	kerrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/client-go/tools/clientcmd"

	"sigs.k8s.io/controller-runtime/pkg/client"
)

// ErrNoOrganizationNamespace is returned when an organization exists but its
// controller has not yet recorded the provisioned namespace on the status.
var ErrNoOrganizationNamespace = errors.New("organization has no provisioned namespace")

// ErrOrganizationNotFound is returned when no Organization CR named by the given
// ID exists in any namespace the caller can see.
var ErrOrganizationNotFound = errors.New("organization not found in any namespace")

// ErrNoKubeconfig is returned when no kubeconfig is configured at all — an
// HTTP-API-only run with no cluster access. It is deliberately distinct from a
// present-but-broken kubeconfig, which is a real fault the caller must surface
// rather than skip over.
var ErrNoKubeconfig = errors.New("no kubeconfig available")

// ErrOrganizationSSOExists is returned when an organization already holds an
// SSO record before a spec starts, and the suite did not make that record, or
// the record changed after the claim read it.  That record may belong to
// another party, so the suite must not change or delete it.  A record that the
// suite made is a leftover.  The claim deletes it and does not return this
// error.
var ErrOrganizationSSOExists = errors.New("organization already holds an SSO record")

// NewKubernetesClient builds a controller-runtime client from KUBECONFIG for
// installing fixtures that have no HTTP API (e.g. Role CRs, or a Group CR
// referencing a role the caller cannot grant).  When no kubeconfig is
// configured at all it returns ErrNoKubeconfig, so cluster-only specs can skip
// on an HTTP-API-only run; a present-but-broken kubeconfig returns a real error.
func NewKubernetesClient() (client.Client, error) {
	config, err := clientcmd.NewNonInteractiveDeferredLoadingClientConfig(
		clientcmd.NewDefaultClientConfigLoadingRules(), nil).ClientConfig()
	if err != nil {
		if clientcmd.IsEmptyConfig(err) {
			return nil, ErrNoKubeconfig
		}

		return nil, fmt.Errorf("loading kubeconfig: %w", err)
	}

	scheme := runtime.NewScheme()
	if err := unikornv1.AddToScheme(scheme); err != nil {
		return nil, fmt.Errorf("registering identity scheme: %w", err)
	}

	if err := corev1.AddToScheme(scheme); err != nil {
		return nil, fmt.Errorf("registering core scheme: %w", err)
	}

	cli, err := client.New(config, client.Options{Scheme: scheme})
	if err != nil {
		return nil, fmt.Errorf("creating kubernetes client: %w", err)
	}

	return cli, nil
}

// OrganizationNamespaces finds the Organization CR named orgID across all
// namespaces — the integration kubeconfig is cluster-scoped — and returns the
// identity namespace the CR lives in (where Role CRs are created) and the
// namespace provisioned for the organization (where groups and other
// org-scoped resources live).  Discovering both from the organization ID keeps
// the suite from needing a separate IDENTITY_NAMESPACE input, since it already
// requires TEST_ORG_ID.
func OrganizationNamespaces(ctx context.Context, cli client.Client, orgID string) (string, string, error) {
	organizations := &unikornv1.OrganizationList{}
	if err := cli.List(ctx, organizations); err != nil {
		return "", "", fmt.Errorf("listing organizations: %w", err)
	}

	for i := range organizations.Items {
		org := &organizations.Items[i]
		if org.Name != orgID {
			continue
		}

		if org.Status.Namespace == "" {
			return "", "", fmt.Errorf("%w: %s", ErrNoOrganizationNamespace, orgID)
		}

		return org.Namespace, org.Status.Namespace, nil
	}

	return "", "", fmt.Errorf("%w: %s", ErrOrganizationNotFound, orgID)
}

// AddGroupMember writes a user onto a Group custom resource directly.  The API
// refuses to add a member to a group carrying a role the caller cannot grant,
// because joining the group would confer that role, so a spec that needs to
// start from "the member is already there" has to seed it out of band.  It
// writes both halves the handlers write: the organization user ID, and the
// subject that RBAC reads.  The subject has no issuer, because RBAC and every
// removal path match a subject by ID alone.
func AddGroupMember(ctx context.Context, cli client.Client, namespace, groupID, userID, subject string) error {
	group := &unikornv1.Group{}

	if err := cli.Get(ctx, client.ObjectKey{Namespace: namespace, Name: groupID}, group); err != nil {
		return fmt.Errorf("getting group %s: %w", groupID, err)
	}

	var changed bool

	if !slices.Contains(group.Spec.UserIDs, userID) {
		group.Spec.UserIDs = append(group.Spec.UserIDs, userID)
		changed = true
	}

	if !group.Spec.HasMemberByID(subject) {
		group.Spec.Subjects = append(group.Spec.Subjects, unikornv1.GroupSubject{ID: subject, Email: subject})
		changed = true
	}

	if !changed {
		return nil
	}

	if err := cli.Update(ctx, group); err != nil {
		return fmt.Errorf("adding member %s to group %s: %w", userID, groupID, err)
	}

	return nil
}

// InstallFixture creates any custom resource and returns a cleanup function
// suitable for DeferCleanup: it returns an error, so a failed teardown fails
// the spec rather than silently leaking the fixture into later specs.  A
// fixture already deleted by the test itself is not an error.
func InstallFixture(ctx context.Context, cli client.Client, object client.Object) (func() error, error) {
	if err := cli.Create(ctx, object); err != nil {
		return nil, fmt.Errorf("creating fixture %s/%s: %w", object.GetNamespace(), object.GetName(), err)
	}

	cleanup := func() error {
		if err := cli.Delete(context.WithoutCancel(ctx), object); err != nil && !kerrors.IsNotFound(err) {
			return fmt.Errorf("deleting fixture %s/%s: %w", object.GetNamespace(), object.GetName(), err)
		}

		return nil
	}

	return cleanup, nil
}

// madeBySuite returns true when the connection ID of the record starts with
// TestConnectionIDPrefix.  Only the suite makes such records.
func madeBySuite(record *unikornv1.OrganizationSSO) bool {
	return record.Spec.ConnectionID != nil && strings.HasPrefix(*record.Spec.ConnectionID, TestConnectionIDPrefix)
}

// removeLeftover deletes a record that the suite made, with the resource
// version that the caller read.  It returns ErrOrganizationSSOExists for a record
// that the suite did not make or that changed after the read.
func removeLeftover(ctx context.Context, cli client.Client, record *unikornv1.OrganizationSSO) error {
	if !madeBySuite(record) {
		return fmt.Errorf("%w: %s/%s", ErrOrganizationSSOExists, record.Namespace, record.Name)
	}

	err := cli.Delete(ctx, record, client.Preconditions{ResourceVersion: &record.ResourceVersion})
	if kerrors.IsConflict(err) {
		return fmt.Errorf("%w: %s/%s", ErrOrganizationSSOExists, record.Namespace, record.Name)
	}

	if err != nil && !kerrors.IsNotFound(err) {
		return fmt.Errorf("deleting leftover sso record %s/%s: %w", record.Namespace, record.Name, err)
	}

	return nil
}

// ClaimOrganizationSSO returns ErrOrganizationSSOExists, naming the record, when
// the SSO record namespace/name exists and the suite did not make it.  It
// returns any other read error, so a spec never takes an unreadable record as
// absent.  A record that the suite made is a leftover of an earlier run that
// stopped before its cleanup.  The claim deletes it with the resource version
// that it read.  If the record changed after the read, the claim returns
// ErrOrganizationSSOExists.  When the record is absent or removed, the claim
// returns a cleanup for DeferCleanup.  The cleanup deletes the record only when
// the suite made it: a record that another party creates while the spec runs
// stays.  The delete carries the resource version that the cleanup read, so a
// record that changes between the read and the delete also stays.
func ClaimOrganizationSSO(ctx context.Context, cli client.Client, namespace, name string) (func() error, error) {
	key := client.ObjectKey{Namespace: namespace, Name: name}

	existing := &unikornv1.OrganizationSSO{}

	err := cli.Get(ctx, key, existing)
	if err != nil && !kerrors.IsNotFound(err) {
		return nil, fmt.Errorf("getting sso record %s/%s: %w", namespace, name, err)
	}

	if err == nil {
		if err := removeLeftover(ctx, cli, existing); err != nil {
			return nil, err
		}
	}

	cleanup := func() error {
		record := &unikornv1.OrganizationSSO{}

		if err := cli.Get(ctx, key, record); err != nil {
			return client.IgnoreNotFound(err)
		}

		if !madeBySuite(record) {
			return nil
		}

		err := cli.Delete(ctx, record, client.Preconditions{ResourceVersion: &record.ResourceVersion})
		if kerrors.IsConflict(err) {
			return nil
		}

		return client.IgnoreNotFound(err)
	}

	return cleanup, nil
}

// IssueClientCertificate asks cert-manager for a client certificate with the
// given common name, signed by the unikorn-client-issuer ClusterIssuer that the
// ingress trusts, and returns it when it is ready.  The cleanup is never nil,
// also on error, and suits DeferCleanup: it deletes the Certificate and its
// Secret, because cert-manager keeps the Secret when the Certificate goes.  The
// name must be unique to the run, because the cleanup deletes by name.
func IssueClientCertificate(ctx context.Context, cli client.Client, namespace, name, commonName string) (tls.Certificate, func() error, error) {
	certificate := &unstructured.Unstructured{}
	certificate.SetGroupVersionKind(schema.GroupVersionKind{Group: "cert-manager.io", Version: "v1", Kind: "Certificate"})
	certificate.SetNamespace(namespace)
	certificate.SetName(name)
	certificate.Object["spec"] = map[string]any{
		"secretName": name + "-tls",
		"commonName": commonName,
		"duration":   "1h",
		"issuerRef": map[string]any{
			"name":  "unikorn-client-issuer",
			"kind":  "ClusterIssuer",
			"group": "cert-manager.io",
		},
	}

	secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name + "-tls"}}

	cleanup := func() error {
		for _, object := range []client.Object{certificate, secret} {
			if err := cli.Delete(context.WithoutCancel(ctx), object); err != nil && !kerrors.IsNotFound(err) {
				return fmt.Errorf("deleting %s/%s: %w", namespace, object.GetName(), err)
			}
		}

		return nil
	}

	if err := cli.Create(ctx, certificate); err != nil {
		return tls.Certificate{}, cleanup, fmt.Errorf("creating certificate %s/%s: %w", namespace, name, err)
	}

	if err := wait.PollUntilContextTimeout(ctx, 2*time.Second, time.Minute, true, certificateReady(cli, certificate)); err != nil {
		return tls.Certificate{}, cleanup, fmt.Errorf("waiting for certificate %s/%s: %w", namespace, name, err)
	}

	if err := cli.Get(ctx, client.ObjectKeyFromObject(secret), secret); err != nil {
		return tls.Certificate{}, cleanup, fmt.Errorf("reading secret %s/%s: %w", namespace, secret.Name, err)
	}

	pair, err := tls.X509KeyPair(secret.Data[corev1.TLSCertKey], secret.Data[corev1.TLSPrivateKeyKey])
	if err != nil {
		return tls.Certificate{}, cleanup, fmt.Errorf("parsing certificate %s/%s: %w", namespace, name, err)
	}

	return pair, cleanup, nil
}

// certificateReady returns a poll condition that holds when the cert-manager
// Certificate has the Ready condition set to True.  A missing Certificate is
// not ready yet.
func certificateReady(cli client.Client, certificate *unstructured.Unstructured) wait.ConditionWithContextFunc {
	return func(ctx context.Context) (bool, error) {
		current := &unstructured.Unstructured{}
		current.SetGroupVersionKind(certificate.GroupVersionKind())

		if err := cli.Get(ctx, client.ObjectKeyFromObject(certificate), current); err != nil {
			return false, client.IgnoreNotFound(err)
		}

		conditions, _, _ := unstructured.NestedSlice(current.Object, "status", "conditions")

		for _, condition := range conditions {
			fields, ok := condition.(map[string]any)
			if ok && fields["type"] == "Ready" && fields["status"] == "True" {
				return true, nil
			}
		}

		return false, nil
	}
}
