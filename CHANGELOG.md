# Releases

## 0.3.0

This release changes the host installation. Review and stage it separately.
Keep the old broker, configuration and service permissions together until
the new path has been tested. Roll back as a complete set.

- The OpenStack adapter now invokes `/usr/local/sbin/openstack-vm-ssh-broker`.
  Use `/etc/openstack-vm-ssh`, the dedicated `vm-ssh-relay` and `vm-ssh-pins`
  accounts, and an explicit project ID to router UUID map. See the
  [broker guide](broker/openstack/README.md) for the new host paths and
  remote receiver alias. Missing mappings fail closed.
- The relay now handles SSH bytes and verified host pins. Guest key leases,
  browser login certificates, shell, transfer, probe and hostname operations
  belong to the embedding application. Existing guest installations are
  untouched. Keep the [0.2.1 source](https://github.com/nshes/openstack-vm-ssh-relay/tree/v0.2.1)
  with legacy deployments until their application-specific integrations migrate.
- The fixed-target broker moved to
  [Browser SSH](https://github.com/nshes/browser-ssh) 0.3.0. Browser SSH
  0.2.1 users should keep the matching relay 0.2.1 checkout until upgrading.
- The Python provider interface and binary WebSocket protocol are unchanged.
  Python 3.11 cancellation now propagates correctly through admission cleanup.

## 0.2.1

- Reject noncanonical and oversized byte-count representations before standalone broker arithmetic.
- Require a verified UUID-scoped hybrid host pin, hybrid signatures and ML-KEM key exchange for OpenStack browser sessions selected by the hybrid marker or explicit hybrid probe.
- Add explicit hybrid console host-key enrollment with an independently verified current fingerprint, preserving existing pins without rotation or downgrade.
- Snapshot legacy account-owned keys through no-follow file descriptors before root SSH uses them; reject unsafe CA paths and hybrid markers.
- Document native OpenSSH prerequisites and the gateway's actual download-byte accounting.
