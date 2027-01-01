"""Tests for the baseline change guard's parsing and validation logic."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))

import baseline_change_guard as g


class TestNameStatusZParsing:
    def test_simple_modification(self):
        entries = g.parse_name_status_z("M\0src/mandata/gate.py\0")
        assert entries == [("M", ["src/mandata/gate.py"])]

    def test_rename_carries_both_paths(self):
        entries = g.parse_name_status_z("R100\0baseline/old.json\0other/new.json\0")
        assert entries == [("R100", ["baseline/old.json", "other/new.json"])]

    def test_deletion(self):
        entries = g.parse_name_status_z("D\0tools/baseline_run.py\0")
        assert entries == [("D", ["tools/baseline_run.py"])]

    def test_filename_with_spaces_and_newline(self):
        name = "baseline/weird name\nwith newline.json"
        entries = g.parse_name_status_z(f"A\0{name}\0")
        assert entries == [("A", [name])]

    def test_filename_with_nonascii_bytes(self):
        name = "baseline/ünicode-.json"
        entries = g.parse_name_status_z(f"M\0{name}\0")
        assert entries == [("M", [name])]

    def test_multiple_entries_mixed(self):
        raw = "M\0a.txt\0R095\0old.txt\0new.txt\0D\0gone.txt\0"
        entries = g.parse_name_status_z(raw)
        assert entries == [
            ("M", ["a.txt"]),
            ("R095", ["old.txt", "new.txt"]),
            ("D", ["gone.txt"]),
        ]

    def test_empty_input(self):
        assert g.parse_name_status_z("") == []

    def test_truncated_rename_rejected(self):
        import pytest
        with pytest.raises(ValueError):
            g.parse_name_status_z("R100\0only-one-path\0")

    def test_missing_terminal_nul_rejected(self):
        import pytest
        with pytest.raises(ValueError):
            g.parse_name_status_z("M\0a.txt")

    def test_unknown_status_rejected(self):
        import pytest
        with pytest.raises(ValueError):
            g.parse_name_status_z("Q\0a.txt\0")

    def test_empty_status_field_rejected(self):
        import pytest
        with pytest.raises(ValueError):
            g.parse_name_status_z("\0M\0a.txt\0")

    def test_empty_rename_destination_rejected(self):
        import pytest
        with pytest.raises(ValueError):
            g.parse_name_status_z("R100\0a.txt\0\0")

    def test_empty_path_rejected(self):
        import pytest
        with pytest.raises(ValueError):
            g.parse_name_status_z("M\0\0")

    def test_git_real_output_accepted(self):
        # representative real git output shape including score suffixes
        raw = "M\0src/x.py\0R093\0old name.py\0new name.py\0D\0gone\0A\0new\0"
        entries = g.parse_name_status_z(raw)
        assert len(entries) == 4


class TestProtectedClassification:
    def hits(self, raw):
        entries = g.parse_name_status_z(raw)
        return sorted({(s, p) for s, paths in entries for p in paths if g.is_protected(p)})

    def test_baseline_content_edit(self):
        assert self.hits("M\0baseline/v0.6.0/python-battery.json\0")

    def test_rename_out_of_protected(self):
        assert self.hits("R100\0baseline/v0.6.0/x.json\0unprotected.json\0")

    def test_rename_into_protected(self):
        assert self.hits("R100\0unprotected.json\0baseline/v0.6.0/x.json\0")

    def test_deletion_of_runner(self):
        assert self.hits("D\0tools/baseline_run.js\0")

    def test_guard_and_workflow_and_codeowners(self):
        assert self.hits("M\0tools/baseline_change_guard.py\0")
        assert self.hits("M\0.github/workflows/verify.yml\0")
        assert self.hits("M\0.github/CODEOWNERS\0")

    def test_unprotected_paths_clean(self):
        assert not self.hits("M\0src/mandata/gate.py\0")
        assert not self.hits("M\0.github/workflows/release.yml\0")
        assert not self.hits("M\0tools/baseline_run copy.py\0")


class TestAttestationValidation:
    BASE = "b" * 40
    HEAD = "c" * 40
    LINE = f"baseline-review-attestation base={BASE} head={HEAD}"

    def test_exact_line_accepted(self):
        assert g.parse_attestation(self.LINE) == (self.BASE, self.HEAD)

    def test_surrounding_whitespace_tolerated(self):
        assert g.parse_attestation(f"  {self.LINE}\n") == (self.BASE, self.HEAD)

    def test_embedded_in_prose_rejected(self):
        assert g.parse_attestation(f"I approve. {self.LINE}") is None
        assert g.parse_attestation(f"{self.LINE}\nlooks good") is None

    def test_quoted_example_rejected(self):
        assert g.parse_attestation(f"> {self.LINE}") is None
        assert g.parse_attestation(f"`{self.LINE}`") is None

    def test_extra_fields_rejected(self):
        assert g.parse_attestation(f"{self.LINE} repo=mandataformat/mandata") is None

    def test_reordered_fields_rejected(self):
        assert g.parse_attestation(
            f"baseline-review-attestation head={self.HEAD} base={self.BASE}"
        ) is None

    def test_partial_sha_rejected(self):
        assert g.parse_attestation(
            f"baseline-review-attestation base={self.BASE[:39]} head={self.HEAD}"
        ) is None

    def test_uppercase_sha_rejected(self):
        assert g.parse_attestation(
            f"baseline-review-attestation base={self.BASE.upper()} head={self.HEAD}"
        ) is None

    def test_empty_and_none_rejected(self):
        assert g.parse_attestation("") is None
        assert g.parse_attestation(None) is None
