# Native hybrid OpenSSH prerequisites

Use native OpenSSH **10.6p2 or a compatible newer release** for the broker's
hybrid client/keygen and the guest's dedicated SSH listener. The released names
are `ssh-mldsa44-ed25519` for the host key, user key and CA signature,
`ssh-mldsa44-ed25519-cert` for the user certificate, and
`mlkem768x25519-sha256` for key exchange. Experimental suffixed signature names
and third-party algorithm plugins are not supported.

Obtain the source and verification instructions from
[OpenSSH Portable](https://www.openssh.org/portable.html). One compatible
[native source release](https://cdn.openbsd.org/pub/OpenBSD/OpenSSH/portable/openssh-10.6p2.tar.gz)
has SHA-256
`9ae44872090cf2f06b3cf9ff147e7f16f309671340763ed2f99248398ae29d5b`.
Verify the publisher's signature/checksum before building with the release's
`INSTALL` instructions and platform prerequisites. Install alongside the
distribution tools in a root-owned physical directory; the OpenStack broker
rejects symlinked or group/other-writable executable/configuration paths.
Set `hybridBinDirectory` to that directory containing `ssh` and `ssh-keygen`;
standalone targets use `TARGET_SSH_BIN` and `TARGET_SSH_KEYGEN_BIN`.

Before enabling a target, check `ssh -Q key` lists the two signature names and
`ssh -Q kex` lists the key exchange. Exercise the chosen binaries with a
disposable listener and independently pinned key first. The source release
does not build/install OpenSSH, create OpenStack project CAs, change guest
sshd, publish console evidence, enable markers or migrate existing host pins.

The operator owns guest listener policy and current boot provenance. For an
OpenStack hybrid listener, allow the hybrid host key, hybrid CA signatures,
`ssh-mldsa44-ed25519-cert` user certificates and ML-KEM key exchange; retain
the scoped login principal, disable forwarding and keep an administrator
recovery route. The client allows the underlying hybrid user-key algorithm
too because OpenSSH uses it to match the certificate to its ephemeral key;
that raw ephemeral public key is not installed on the guest. Enabling the
client alone does not change guest policy or earlier SSH hops.

Standalone `TARGET_AUTH_MODE=hybrid-cert` selects short-lived user
certificates. Its host pin remains independently configured; choose
`TARGET_HOST_KEY_TYPE=mldsa44-ed25519` only after verifying that host key.
The OpenStack marker's stricter transport/pin behavior and explicit enrollment
procedure are described in [the OpenStack broker guide](openstack/README.md).
