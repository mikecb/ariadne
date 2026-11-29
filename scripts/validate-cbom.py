#!/usr/bin/env python3
"""Validate a CBOM against the official CycloneDX 1.6 JSON schema.

    ariadne report --format cbom capture.jsonl > cbom.json
    scripts/validate-cbom.py SCHEMA_DIR cbom.json

SCHEMA_DIR must hold bom-1.6.schema.json, spdx.schema.json and
jsf-0.82.schema.json from https://github.com/CycloneDX/specification
(directory "schema"). Needs the "jsonschema" Python package.
"""
import json, sys
from jsonschema import Draft7Validator
from referencing import Registry, Resource
d = sys.argv[1]
load = lambda n: json.load(open(f"{d}/{n}"))
schema = load("bom-1.6.schema.json")
reg = Registry().with_resources([
    ("http://cyclonedx.org/schema/spdx.schema.json", Resource.from_contents(load("spdx.schema.json"))),
    ("http://cyclonedx.org/schema/jsf-0.82.schema.json", Resource.from_contents(load("jsf-0.82.schema.json"))),
    ("spdx.schema.json", Resource.from_contents(load("spdx.schema.json"))),
    ("jsf-0.82.schema.json", Resource.from_contents(load("jsf-0.82.schema.json"))),
])
errs = sorted(Draft7Validator(schema, registry=reg).iter_errors(json.load(open(sys.argv[2]))), key=lambda e: list(e.path))
for e in errs[:15]:
    print("/".join(map(str, e.path)), "->", e.message[:160])
print("VALID" if not errs else f"{len(errs)} errors")
