"""SQL injection and unsafe deserialization, with safe look-alikes."""

import tempfile
import unittest
from pathlib import Path
from textwrap import indent

from canop.taint.engine import TaintEngine

WEB = """
import _pickle
import pickle
import dill
import numpy as np
import pandas as pd
import torch
import yaml
import mysql.connector
from flask import request
from psycopg2 import sql
from yaml import SafeLoader
from helpers import escape_sqlite, quote_identifier, tidy
from models import User
db = mysql.connector.connect()

def handler():
    value = request.args.get("value")
"""

VULNERABLE = {
    "mysql_connector": (
        "CWE-89",
        'db.reader.execute("select * from t where a = \'" + value + "\'")',
    ),
    "django_raw": ("CWE-89", "User.objects.raw(f\"select * from t where a = '{value}'\")"),
    "pandas_sql": ("CWE-89", 'pd.read_sql(f"select * from {value}", db)'),
    "unknown_helper": ("CWE-89", 'db.reader.execute(f"select * from {tidy(value)}")'),
    "pickle_file": ("CWE-502", 'pickle.load(request.files["f"])'),
    "pickle_class": ("CWE-502", 'pickle.Unpickler(request.files["f"]).load()'),
    "c_pickle": ("CWE-502", "_pickle.loads(value)"),
    "dill": ("CWE-502", "dill.loads(value)"),
    "numpy_pickle": ("CWE-502", "np.load(value, allow_pickle=True)"),
    "torch": ("CWE-502", "torch.load(value)"),
    "yaml_default": ("CWE-502", "yaml.load(value)"),
    "yaml_unsafe": ("CWE-502", "yaml.unsafe_load(value)"),
    "yaml_all": ("CWE-502", "yaml.load_all(value, Loader=yaml.Loader)"),
}

SAFE = {
    "parameters": 'db.reader.execute("select * from t where a = %s", (value,))',
    "escaped_name": 'db.reader.execute(f"select * from {escape_sqlite(value)}")',
    "quoted_name": 'db.reader.execute("select * from " + quote_identifier(value))',
    "composed": 'db.reader.execute(sql.SQL("select {}").format(sql.Identifier(value)))',
    "api_client": "payment.client.execute(value)",
    "numpy_default": "np.load(value)",
    "torch_weights": "torch.load(value, weights_only=True)",
    "yaml_safe": "yaml.safe_load(value)",
    "yaml_safe_keyword": "yaml.load(value, Loader=yaml.SafeLoader)",
    "yaml_safe_positional": "yaml.load(value, SafeLoader)",
}

HELPER = "import sqlite3\ncursor = sqlite3.connect('a').cursor()\n\ndef find(name{annotation}):\n"

UNSAFE_HELPERS = {
    "percent": ("", "cursor.execute(\"select * from t where a = '%s'\" % name)"),
    "fstring": (": str", "cursor.execute(f\"select * from t where a = '{name}'\")"),
    "format": ("", "cursor.execute(\"select * from t where a = '{}'\".format(name))"),
    "unquoted": ("", 'cursor.execute("select * from t where a = " + name)'),
    "like": ("", "cursor.execute(f\"select * from t where a like '%{name}%'\")"),
    "built_in_steps": (
        "",
        "query = 'select * from t where 1=1'\nquery += f\" and a = '{name}'\"\n"
        "cursor.execute(query)",
    ),
    "optional": (": str | None = None", "cursor.execute(f\"delete from t where a = '{name}'\")"),
}

SAFE_HELPERS = {
    "parameters": ("", 'cursor.execute("select * from t where a = ?", (name,))'),
    "number": (": int", 'cursor.execute(f"select * from t where a = {name}")'),
    "table_name": ("", 'cursor.execute(f"select * from {name}")'),
    "joined_column": ("", 'cursor.execute(f"select * from a join b on a.id = {name}.id")'),
    "whole_query": ("", "cursor.execute(name)"),
    "converted": ("", 'cursor.execute(f"select * from t where a = {int(name)}")'),
    "placeholders": (
        "",
        'marks = ",".join("?" for _ in name)\n'
        'cursor.execute(f"select * from t where a in ({marks})", name)',
    ),
}


def analyze(source, mode="balanced"):
    with tempfile.TemporaryDirectory() as directory:
        Path(directory, "app.py").write_text(source, encoding="utf-8")
        return TaintEngine(mode).analyze_files(Path(directory))


class SqlAndDeserializationTests(unittest.TestCase):
    def test_vulnerable_patterns_are_reported(self):
        for name, (cwe, body) in VULNERABLE.items():
            with self.subTest(name):
                findings = analyze(WEB + indent(body, "    ") + "\n")
                self.assertEqual([finding["cwe"] for finding in findings], [cwe])

    def test_safe_patterns_are_not_reported(self):
        for name, body in SAFE.items():
            with self.subTest(name):
                self.assertEqual(analyze(WEB + indent(body, "    ") + "\n"), [])

    def test_helpers_that_insert_values_into_sql_are_reported(self):
        for name, (annotation, body) in UNSAFE_HELPERS.items():
            with self.subTest(name):
                source = HELPER.replace("{annotation}", annotation) + indent(body, "    ") + "\n"
                findings = analyze(source)
                self.assertEqual([finding["cwe"] for finding in findings], ["CWE-89"])
                self.assertEqual(findings[0]["source"]["kind"], "PARAMETER")
                self.assertEqual(findings[0]["confidence"], "MEDIUM")

    def test_safe_helpers_are_not_reported(self):
        for name, (annotation, body) in SAFE_HELPERS.items():
            with self.subTest(name):
                source = HELPER.replace("{annotation}", annotation) + indent(body, "    ") + "\n"
                self.assertEqual(analyze(source), [])

    def test_helper_is_judged_by_its_callers_in_the_same_file(self):
        helper = (
            HELPER.replace("{annotation}", "")
            + "    cursor.execute(f\"select * from t where a = '{name}'\")\n\n"
        )
        self.assertEqual(analyze(helper + "find('admin')\n"), [])
        findings = analyze(helper + "find(input())\n")
        self.assertEqual([finding["source"]["kind"] for finding in findings], ["STDIN"])

    def test_deep_mode_reports_parameters_used_as_code_or_serialized_data(self):
        source = "import pickle\n\ndef load(data):\n    return pickle.loads(data)\n"
        self.assertEqual(analyze(source), [])
        findings = analyze(source, "deep")
        self.assertEqual([(f["cwe"], f["confidence"]) for f in findings], [("CWE-502", "LOW")])


if __name__ == "__main__":
    unittest.main()
