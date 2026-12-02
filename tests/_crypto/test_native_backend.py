"""Port of ``src/crypto/__tests__/native-backend.test.ts``."""

from __future__ import annotations

from zapy._crypto.native_backend import (
    is_backend_absence,
    resolve_native_crypto_backend,
)


class _CodedError(Exception):
    def __init__(self, message: str, code: str) -> None:
        super().__init__(message)
        self.code = code


def _module_not_found(message: str) -> _CodedError:
    return _CodedError(message, "MODULE_NOT_FOUND")


_NAPI_PKG = "Cannot find module '@zapo-js/native'"
_WASM_GLUE = "Cannot find module '@zapo-js/native/wasm/pkg/zapo_native_wasm.js'"
_WIN_BINDING = (
    "Cannot find module 'C:\\app\\node_modules\\@zapo-js\\native\\binding.js'"
)
_WIN_GLUE = (
    "Cannot find module "
    "'C:\\app\\node_modules\\@zapo-js\\native\\wasm\\pkg\\zapo_native_wasm.js'"
)
_WIN_WASM_BIN = (
    "Cannot find module "
    "'C:\\app\\node_modules\\@zapo-js\\native\\wasm\\pkg\\zapo_native_wasm_bg.wasm'"
)
_POSIX_WASM_BIN = (
    "Cannot find module '/app/node_modules/@zapo-js/native/wasm/pkg/"
    "zapo_native_wasm_bg.wasm'"
)
_CORRUPT_WASM = (
    "WebAssembly.Module(): expected magic word 00 61 73 6d, found 01 02 03 04 @+0"
)


def test_missing_package_is_absence_for_both_backends() -> None:
    assert is_backend_absence("napi", _module_not_found(_NAPI_PKG)) is True
    assert is_backend_absence("wasm", _module_not_found(_WASM_GLUE)) is True

    esm_variant = _CodedError(
        "Cannot find package '@zapo-js/native' imported from /app/index.mjs",
        "ERR_MODULE_NOT_FOUND",
    )
    assert is_backend_absence("napi", esm_variant) is True


def test_missing_entry_files_are_absence() -> None:
    assert is_backend_absence("napi", _module_not_found(_WIN_BINDING)) is True
    assert is_backend_absence("wasm", _module_not_found(_WIN_GLUE)) is True


def test_loader_without_platform_binary_is_absence() -> None:
    loader_miss = Exception(
        "Cannot find native binding. npm has a bug related to optional dependencies"
    )
    assert is_backend_absence("napi", loader_miss) is True


def test_missing_require_stays_silent_but_other_reference_errors_do_not() -> None:
    assert is_backend_absence("napi", ReferenceError("require is not defined")) is True
    assert is_backend_absence("wasm", ReferenceError("require is not defined")) is True
    assert is_backend_absence("wasm", ReferenceError("foo is not defined")) is False


def test_broken_backends_are_never_absence() -> None:
    assert is_backend_absence("wasm", _module_not_found(_WIN_WASM_BIN)) is False
    assert is_backend_absence("wasm", _module_not_found(_POSIX_WASM_BIN)) is False
    assert is_backend_absence("wasm", Exception(_CORRUPT_WASM)) is False
    assert is_backend_absence(
        "napi", _module_not_found("Cannot find module 'some-internal-dependency'")
    ) is False
    broken_elf = Exception("dlopen failed: invalid ELF header")
    assert is_backend_absence("napi", broken_elf) is False
    assert is_backend_absence("napi", None) is False
    assert is_backend_absence("napi", "not an error") is False


def test_no_accelerator_in_pure_python() -> None:
    resolve_native_crypto_backend()  # must not raise; contract is always None
