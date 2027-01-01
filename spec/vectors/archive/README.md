# Archived credential conformance vectors (v0.5 canonical format)

These files are preserved byte-identical from the pre-v0.6 specification
era. They encode the credential canonicalization that the issue #106
audit found vulnerable: comma-joined collections inside the canonical
form, positional pipe-delimited eras before it, and authority fields
(scope, confirmation, decay, revalidation) absent from the signed input
entirely in the v0.4.25-v0.4.30 releases.

They are kept because they are the historical record of what conforming
implementations were tested against, and independent conformance work
has already taken place against them. A conformance claim against these
vectors must be read accordingly: it demonstrates reproduction of the
vulnerable format, not validation of secure credential coverage. The
defects are normative in these files in the precise sense that a
byte-correct implementation of them reproduces the vulnerability.

The active credential conformance vectors are regenerated under the
MMF-CREDENTIAL-v1 canonical contract. Verification of archived vectors
is legitimate for historical evidence inspection only, never for
authorizing new spending.

Archived at the v0.6 correction, format change approved in the #106
architectural review.
