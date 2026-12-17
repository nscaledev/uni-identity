/*
Copyright 2024-2025 the Unikorn Authors.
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

package jose_test

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	unikornv1 "github.com/unikorn-cloud/identity/pkg/apis/unikorn/v1alpha1"
	"github.com/unikorn-cloud/identity/pkg/jose"
	josetesting "github.com/unikorn-cloud/identity/pkg/jose/testing"

	coordinationv1 "k8s.io/api/coordination/v1"
	kerrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes/scheme"
	coordinationclient "k8s.io/client-go/kubernetes/typed/coordination/v1"
	fakecoordination "k8s.io/client-go/kubernetes/typed/coordination/v1/fake"
	clientgotesting "k8s.io/client-go/testing"
	"k8s.io/utils/ptr"

	ctrlclient "sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

type TestClaims struct {
	Foo string `json:"foo"`
}

func getScheme(t *testing.T) *runtime.Scheme {
	t.Helper()

	s := runtime.NewScheme()
	require.NoError(t, scheme.AddToScheme(s))
	require.NoError(t, unikornv1.AddToScheme(s))

	return s
}

// TestRotation tests the behaviour of the low level certificate rotation code, ensuring
// our shadown keys are kept in sync with what's provided by cert-manager.
func TestRotation(t *testing.T) {
	t.Parallel()

	client := fake.NewClientBuilder().WithScheme(getScheme(t)).Build()

	key1 := josetesting.RotateCertificate(t, client)

	options := &jose.Options{
		IssuerSecretName: josetesting.KeySecretName,
		RotationPeriod:   josetesting.RefreshPeriod,
	}

	issuer := jose.NewJWTIssuer(client, client, josetesting.Namespace, options)

	ctx := t.Context()

	require.NoError(t, issuer.Run(ctx, &josetesting.FakeCoordinationClientGetter{}))

	// After at least one tick, expect the primary copy to exist, and the secondary not to.
	time.Sleep(josetesting.RefreshPeriod * 2)
	josetesting.CheckSigningKeys(t, client, key1)

	// After ar at least another tick, expect the state to be the same.
	time.Sleep(josetesting.RefreshPeriod)
	josetesting.CheckSigningKeys(t, client, key1)

	// Rotate the certificate, and after at least one tick the primary should be updated
	// and the old primary copied to the secondary.
	key2 := josetesting.RotateCertificate(t, client)

	time.Sleep(josetesting.RefreshPeriod * 2)
	josetesting.CheckSigningKeys(t, client, key2, key1)

	// After ar at least another tick, expect the state to be the same.
	time.Sleep(josetesting.RefreshPeriod)
	josetesting.CheckSigningKeys(t, client, key2, key1)

	// And one more time...
	key3 := josetesting.RotateCertificate(t, client)

	time.Sleep(josetesting.RefreshPeriod * 2)
	josetesting.CheckSigningKeys(t, client, key3, key2)
}

// TestSigningKeysCreatedOnLeadership tests that a new leader creates the signing keys
// straight away, rather than after the first rotation period.
func TestSigningKeysCreatedOnLeadership(t *testing.T) {
	t.Parallel()

	client := fake.NewClientBuilder().WithScheme(getScheme(t)).Build()

	key := josetesting.RotateCertificate(t, client)

	options := &jose.Options{
		IssuerSecretName: josetesting.KeySecretName,
		RotationPeriod:   time.Hour,
	}

	issuer := jose.NewJWTIssuer(client, client, josetesting.Namespace, options)

	ctx, cancel := context.WithCancel(t.Context())

	done := make(chan struct{})

	go func() {
		defer close(done)
		issuer.StartLeading(ctx)
	}()

	t.Cleanup(func() {
		cancel()
		<-done
	})

	require.Eventually(t, func() bool {
		var signingKeys unikornv1.SigningKey

		return client.Get(ctx, ctrlclient.ObjectKey{Namespace: josetesting.Namespace, Name: jose.SigningKeyName}, &signingKeys) == nil
	}, 5*time.Second, 10*time.Millisecond)

	josetesting.CheckSigningKeys(t, client, key)
}

// contestedLease is a coordination client whose Lease is free, except that
// while held is set another replica holds it and renews it on every read.
type contestedLease struct {
	fake *clientgotesting.Fake
	held atomic.Bool
}

func newContestedLease() *contestedLease {
	c := &contestedLease{
		fake: &clientgotesting.Fake{},
	}

	c.fake.PrependReactor("get", "leases", func(clientgotesting.Action) (bool, runtime.Object, error) {
		if !c.held.Load() {
			return false, nil, nil
		}

		now := metav1.NewMicroTime(time.Now())

		lease := &coordinationv1.Lease{
			Spec: coordinationv1.LeaseSpec{
				HolderIdentity:       ptr.To("another-replica"),
				LeaseDurationSeconds: ptr.To[int32](60),
				AcquireTime:          &now,
				RenewTime:            &now,
			},
		}

		return true, lease, nil
	})

	// The leader renews optimistically without a read, so refuse that too.
	c.fake.PrependReactor("update", "leases", func(action clientgotesting.Action) (bool, runtime.Object, error) {
		if !c.held.Load() {
			return false, nil, nil
		}

		return true, nil, kerrors.NewConflict(schema.GroupResource{Group: "coordination.k8s.io", Resource: "leases"}, "", nil)
	})

	return c
}

func (c *contestedLease) Client() (coordinationclient.CoordinationV1Interface, error) {
	return &fakecoordination.FakeCoordinationV1{Fake: c.fake}, nil
}

// TestElectionRejoinsAfterLosingLease tests that a replica that loses the Lease
// stands again, so key rotation resumes once it wins the Lease back.
func TestElectionRejoinsAfterLosingLease(t *testing.T) {
	t.Parallel()

	client := fake.NewClientBuilder().WithScheme(getScheme(t)).Build()

	key1 := josetesting.RotateCertificate(t, client)

	options := &jose.Options{
		IssuerSecretName: josetesting.KeySecretName,
		RotationPeriod:   100 * time.Millisecond,
		LeaseDuration:    time.Second,
		RenewDeadline:    500 * time.Millisecond,
		RetryPeriod:      100 * time.Millisecond,
	}

	issuer := jose.NewJWTIssuer(client, client, josetesting.Namespace, options)

	ctx := t.Context()

	lease := newContestedLease()

	require.NoError(t, issuer.Run(ctx, lease))

	signingKeysExist := func() bool {
		var signingKeys unikornv1.SigningKey

		return client.Get(ctx, ctrlclient.ObjectKey{Namespace: josetesting.Namespace, Name: jose.SigningKeyName}, &signingKeys) == nil
	}

	require.Eventually(t, signingKeysExist, 5*time.Second, 10*time.Millisecond)
	josetesting.CheckSigningKeys(t, client, key1)

	// Another replica takes the Lease; past the renew deadline this one has
	// lost it, so a reissued key is not rotated in.
	lease.held.Store(true)
	time.Sleep(4 * options.RenewDeadline)

	key2 := josetesting.RotateCertificate(t, client)

	time.Sleep(5 * options.RotationPeriod)
	josetesting.CheckSigningKeys(t, client, key1)

	// The Lease is free again: this replica should take it and rotate.
	lease.held.Store(false)

	require.Eventually(t, func() bool {
		var signingKeys unikornv1.SigningKey

		if err := client.Get(ctx, ctrlclient.ObjectKey{Namespace: josetesting.Namespace, Name: jose.SigningKeyName}, &signingKeys); err != nil {
			return false
		}

		return len(signingKeys.Spec.PrivateKeys) == 2
	}, 5*time.Second, 10*time.Millisecond)

	josetesting.CheckSigningKeys(t, client, key2, key1)
}

// TestJWTIssue tests that issued JWTs validate across key rotation, and cease working
// when a key is rotated out.
func TestJWTIssue(t *testing.T) {
	t.Parallel()

	client := fake.NewClientBuilder().WithScheme(getScheme(t)).Build()

	josetesting.RotateCertificate(t, client)

	options := &jose.Options{
		IssuerSecretName: josetesting.KeySecretName,
		RotationPeriod:   josetesting.RefreshPeriod,
	}

	issuer := jose.NewJWTIssuer(client, client, josetesting.Namespace, options)

	ctx := t.Context()

	require.NoError(t, issuer.Run(ctx, &josetesting.FakeCoordinationClientGetter{}))

	// Wait for the primary key to be rotated in.
	time.Sleep(josetesting.RefreshPeriod * 2)

	claims := &TestClaims{
		Foo: "bar",
	}

	// Check the token can be issued, and validates.
	token1, err := issuer.EncodeJWT(ctx, claims)
	require.NoError(t, err)

	var decodedClaims TestClaims

	require.NoError(t, issuer.DecodeJWT(ctx, token1, &decodedClaims))

	// Rotate the key, check the existing token and a new on validate.
	josetesting.RotateCertificate(t, client)

	time.Sleep(josetesting.RefreshPeriod * 2)

	token2, err := issuer.EncodeJWT(ctx, claims)
	require.NoError(t, err)

	require.NoError(t, issuer.DecodeJWT(ctx, token1, &decodedClaims))
	require.NoError(t, issuer.DecodeJWT(ctx, token2, &decodedClaims))

	// Do it again, the first token shouldn't work any more, but the second one should.
	josetesting.RotateCertificate(t, client)

	time.Sleep(josetesting.RefreshPeriod * 2)

	require.Error(t, issuer.DecodeJWT(ctx, token1, &decodedClaims))
	require.NoError(t, issuer.DecodeJWT(ctx, token2, &decodedClaims))
}

// TestJWEIssue tests that issued encrypted JWTs validate across key rotation, and cease working
// when a key is rotated out.
func TestJWEIssue(t *testing.T) {
	t.Parallel()

	client := fake.NewClientBuilder().WithScheme(getScheme(t)).Build()

	josetesting.RotateCertificate(t, client)

	options := &jose.Options{
		IssuerSecretName: josetesting.KeySecretName,
		RotationPeriod:   josetesting.RefreshPeriod,
	}

	issuer := jose.NewJWTIssuer(client, client, josetesting.Namespace, options)

	ctx := t.Context()

	require.NoError(t, issuer.Run(ctx, &josetesting.FakeCoordinationClientGetter{}))

	// Wait for the primary key to be rotated in.
	time.Sleep(josetesting.RefreshPeriod * 2)

	claims := &TestClaims{
		Foo: "bar",
	}

	// Check the token can be issued, and validates.
	token1, err := issuer.EncodeJWEToken(ctx, claims, jose.TokenTypeAccessToken)
	require.NoError(t, err)

	var decodedClaims TestClaims

	require.NoError(t, issuer.DecodeJWEToken(ctx, token1, &decodedClaims, jose.TokenTypeAccessToken))

	// Rotate the key, check the existing token and a new on validate.
	josetesting.RotateCertificate(t, client)

	time.Sleep(josetesting.RefreshPeriod * 2)

	token2, err := issuer.EncodeJWEToken(ctx, claims, jose.TokenTypeAccessToken)
	require.NoError(t, err)

	require.NoError(t, issuer.DecodeJWEToken(ctx, token1, &decodedClaims, jose.TokenTypeAccessToken))
	require.NoError(t, issuer.DecodeJWEToken(ctx, token2, &decodedClaims, jose.TokenTypeAccessToken))

	// Do it again, the first token shouldn't work any more, but the second one should.
	josetesting.RotateCertificate(t, client)

	time.Sleep(josetesting.RefreshPeriod * 2)

	require.Error(t, issuer.DecodeJWEToken(ctx, token1, &decodedClaims, jose.TokenTypeAccessToken))
	require.NoError(t, issuer.DecodeJWEToken(ctx, token2, &decodedClaims, jose.TokenTypeAccessToken))
}
