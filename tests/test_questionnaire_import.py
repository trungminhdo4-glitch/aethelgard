"""Questionnaire CSV import robustness (Wave 221): real customer exports.

Covers Excel-DE `;` delimiters, UTF-8-BOM, cp1252, blank lines,
`frage` headers, and hard failures staying inside QuestionnaireError.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from aethelgard.questionnaire import QuestionnaireError, read_questionnaire_csv


def _write(path: Path, payload: bytes) -> Path:
    path.write_bytes(payload)
    return path


def test_comma_utf8_baseline(tmp_path: Path) -> None:
    csv_path = _write(
        tmp_path / "q.csv",
        b"question_id,question\nQ1,Wie sichern Sie Backups?\n",
    )
    questions = read_questionnaire_csv(csv_path)
    assert [item.question_id for item in questions] == ["Q1"]
    assert questions[0].row_number == 2


def test_semicolon_excel_de(tmp_path: Path) -> None:
    csv_path = _write(
        tmp_path / "q.csv",
        b"question_id;question\nQ1;Wie sichern Sie Backups?\nQ2;Wer ist DPO?\n",
    )
    questions = read_questionnaire_csv(csv_path)
    assert [item.question_id for item in questions] == ["Q1", "Q2"]


def test_utf8_bom_header(tmp_path: Path) -> None:
    csv_path = _write(
        tmp_path / "q.csv",
        "question_id,question\nQ1,Backup-Strategie?\n".encode("utf-8-sig"),
    )
    questions = read_questionnaire_csv(csv_path)
    assert len(questions) == 1


def test_cp1252_fallback(tmp_path: Path) -> None:
    csv_path = _write(
        tmp_path / "q.csv",
        "question_id,question\nQ1,Gewährleistung für Übertragung?\n".encode("cp1252"),
    )
    questions = read_questionnaire_csv(csv_path)
    assert questions[0].question.startswith("Gewährleistung")


def test_blank_lines_skipped(tmp_path: Path) -> None:
    csv_path = _write(
        tmp_path / "q.csv",
        b"question_id,question\nQ1,Backup?\n\n   \nQ2,DPO?\n",
    )
    questions = read_questionnaire_csv(csv_path)
    assert [item.question_id for item in questions] == ["Q1", "Q2"]
    assert questions[1].row_number == 4  # csv skips the truly-empty line


def test_frage_header_alias(tmp_path: Path) -> None:
    csv_path = _write(
        tmp_path / "q.csv",
        b"id;frage\nQ1;Backup-Strategie?\n",
    )
    questions = read_questionnaire_csv(csv_path)
    assert questions[0].question_id == "Q1"


def test_semicolon_crlf_with_blank_line(tmp_path: Path) -> None:
    payload = b"question_id;frage\r\nQ1;Backup-Strategie?\r\n\r\nQ2;DPO?\r\n"
    csv_path = _write(tmp_path / "q.csv", payload)
    questions = read_questionnaire_csv(csv_path)
    assert [item.question_id for item in questions] == ["Q1", "Q2"]


def test_missing_question_column_stays_typed(tmp_path: Path) -> None:
    csv_path = _write(tmp_path / "q.csv", b"foo,bar\n1,2\n")
    with pytest.raises(QuestionnaireError, match="missing question column"):
        read_questionnaire_csv(csv_path)


def test_undecodable_bytes_stay_typed(tmp_path: Path) -> None:
    csv_path = _write(tmp_path / "q.bin", b"\xff\xfe\x00\xff-not-text-\xff")
    with pytest.raises(QuestionnaireError):
        read_questionnaire_csv(csv_path)


def test_missing_file_stays_typed(tmp_path: Path) -> None:
    with pytest.raises(QuestionnaireError, match="not readable"):
        read_questionnaire_csv(tmp_path / "does-not-exist.csv")


def test_duplicate_ids_rejected(tmp_path: Path) -> None:
    csv_path = _write(
        tmp_path / "q.csv",
        b"question_id,question\nQ1,A?\nQ1,B?\n",
    )
    with pytest.raises(QuestionnaireError, match="duplicates question_id"):
        read_questionnaire_csv(csv_path)
