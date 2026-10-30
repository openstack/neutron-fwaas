Neutron FWaaS Style Commandments
================================

Please see the Neutron HACKING.rst file for style commandments for
neutron-fwaas:

`Neutron HACKING.rst <https://opendev.org/openstack/neutron/src/branch/master/HACKING.rst>`_

Type Annotations
----------------

- New code must be fully annotated: every parameter and return value of new
  or modified functions and methods should have a type annotation.
- All non-test code is type-checked with ``disallow_untyped_defs`` enforced
  globally by ``tox -e mypy`` (which is also run as part of ``tox -e pep8``).
- Avoid ``Any`` in public signatures where a more specific type is available.
- Annotations must not change runtime behaviour.
