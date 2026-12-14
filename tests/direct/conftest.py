"""Compatibility shim: genlayer-test 0.30.2 expects a v0.3 `from genlayer import calldata`
layout, while the official write-contract runner pin (py-genlayer:1jb45aa8...) still
exports calldata at genlayer.py.calldata. This keeps the contract on the documented
Studio-friendly API and still lets direct-mode tests inject the message context.

The loader imports these helpers by name, so both sdk_compat and loader must be patched.
"""

from __future__ import annotations

import gltest.direct.loader as _loader
import gltest.direct.sdk_compat as _compat
import gltest.direct.wasi_mock as _wasi

_orig_import_calldata = _compat.import_calldata
_orig_import_types = _compat.import_types


def _import_calldata():
    try:
        return _orig_import_calldata()
    except ImportError:
        from genlayer.py import calldata

        return calldata


def _import_types():
    try:
        return _orig_import_types()
    except ImportError:
        import genlayer.py.types as sdk_types

        return sdk_types


def _import_address():
    return _import_types().Address


_compat.import_calldata = _import_calldata
_compat.import_types = _import_types
_compat.import_address = _import_address
_loader.import_calldata = _import_calldata
_loader.import_address = _import_address
_wasi.import_calldata = _import_calldata


_orig_allocate = _loader._allocate_contract


def _allocate_contract(contract_cls, vm, *args, **kwargs):
    """Use the official skill-era storage path when the v0.3 layout is absent."""
    try:
        from genlayer.py.storage import ROOT_SLOT_ID
        from genlayer.py.storage._internal.generate import (
            ORIGINAL_INIT_ATTR,
            _storage_build,
        )
    except ImportError:
        return _orig_allocate(contract_cls, vm, *args, **kwargs)

    td = _storage_build(contract_cls, {})
    slot = vm._storage.get_store_slot(ROOT_SLOT_ID)
    instance = td.get(slot, 0)
    init = getattr(td, "cls", None)
    if init is None:
        init = getattr(contract_cls, "__init__", None)
    else:
        init = getattr(init, "__init__", None)
    if init is not None:
        if hasattr(init, ORIGINAL_INIT_ATTR):
            init = getattr(init, ORIGINAL_INIT_ATTR)
        init(instance, *args, **kwargs)
    return instance


_loader._allocate_contract = _allocate_contract


_orig_patch_nondet = _loader._patch_run_nondet_for_direct_mode


def _patch_run_nondet_for_direct_mode() -> None:
    """Also patch the official skill-era gl.vm.run_nondet_unsafe path."""
    _orig_patch_nondet()
    try:
        import genlayer.gl.vm as gl_vm
        from genlayer.py.types import Lazy
    except ImportError:
        return
    if getattr(gl_vm, "_direct_mode_patched_unsafe", False):
        return

    def _direct_run_nondet_unsafe(leader_fn, validator_fn, /, **kwargs):
        from gltest.direct import wasi_mock

        vm = wasi_mock.get_vm()
        vm._in_nondet = True
        try:
            return leader_fn()
        finally:
            vm._in_nondet = False

    def eager(leader_fn, validator_fn, /, **kwargs):
        return _direct_run_nondet_unsafe(leader_fn, validator_fn, **kwargs)

    def lazy(leader_fn, validator_fn, /, **kwargs):
        return Lazy(lambda: _direct_run_nondet_unsafe(leader_fn, validator_fn, **kwargs))

    eager.lazy = lazy
    gl_vm.run_nondet_unsafe = eager
    if hasattr(gl_vm, "run_nondet"):
        gl_vm.run_nondet = eager
    gl_vm._direct_mode_patched_unsafe = True


_loader._patch_run_nondet_for_direct_mode = _patch_run_nondet_for_direct_mode
