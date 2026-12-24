# Optional hybrid guest host keys

SSH negotiation and user authentication happen on the client and guest. The
relay forwards the resulting bytes. It does not provision SSH or select the
client algorithms.

To read a verified `ssh-mldsa44-ed25519` pin, install a compatible native
OpenSSH `ssh-keygen` in the configured `hybridBinDirectory`. The directory
and executable must be physical, root-owned and unwritable by group or others.
The default path is `/opt/openstack-vm-openssh/bin`.

Check client and guest support before changing any host key. Independently
verify the fingerprint for the current guest boot and follow the
[enrollment procedure](openstack/README.md#verified-host-key-enrollment).
Existing pins remain unchanged until the operator reviews a rotation.
