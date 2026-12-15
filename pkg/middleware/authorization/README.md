# `pkg/middleware/authorization`

This package carries request-local authorization facts through the middleware and handler stack.

## Intent

`pkg/middleware/authorization` is a context-and-header helper package for normalized authorization
state.

It exists to make the already-established identity facts of a request available to later layers
without forcing each package to rediscover them from raw headers or tokens.

Its main responsibilities are:

- carry normalized authorization information in request context
- distinguish user, service account, and system account request modes
- carry the client certificate that the request acts with in the context, and
  write it into the relay header of an outbound call with `InjectClientCert`

## Invariants

- `Info` is the canonical request-local authorization payload.
- Authorization facts are set once by trusted middleware and then consumed downstream.
- The validator in `pkg/middleware/openapi` is the only reader of the relay
  header. It puts a relayed certificate into the context only from a listed
  relayer whose relayed certificate the client CA signed (see [Relayed Client
  Certificates](../openapi/README.md#relayed-client-certificates)).
- This package defines the header name `ClientCertificateHeader` and the context
  helpers. It does not read the header.
- The certificate in the context is the escaped PEM text of the accepted header,
  verbatim. The system-account check and the bound-token check use it.
- The certificate is request context, not process state.
- This package does not itself authenticate the request; it carries the results of authentication.
- `Holder` carries the caller out of authentication to a middleware that runs outside it, such as
  audit: authentication adds the caller to a context that only reaches inward. It is filled once,
  during the request, and read only after the inner handlers have returned. See
  [`pkg/middleware/audit`](../audit/README.md).

## Caveats

- The package is intentionally small, but it sits on a trust boundary because downstream packages
  assume the information here has already been normalized by trusted middleware.
- A relayed certificate is only as trustworthy as the relayer list and the
  client CA file of the service. An importing service with an empty list
  accepts no relay.
- Incorrect or missing context population here breaks later principal, RBAC, and audit behaviour.

## Related Documentation

- [`pkg/middleware/openapi`](../openapi/README.md), which populates and consumes this context
- [`pkg/oauth2`](../../oauth2/README.md), which provides bearer-token userinfo and token facts
- [`pkg/principal`](../../principal/README.md), which carries delegated identity alongside these
  authorization facts
