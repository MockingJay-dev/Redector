#!/usr/bin/env python3
"""
Mockingjay Redactor - safely redact sensitive information from documents.

A workflow tool for security researchers and pentesters who need to share
documents (Burp exports, HTTP captures, methodology writeups) without
leaking client identities, credentials, or PII.

USAGE
=====

Initialise a new engagement:
    python3 redact.py --init my-client

List engagements:
    python3 redact.py --list

Redact a document:
    python3 redact.py -e my-client -i input.xml

Redact with strict mode:
    python3 redact.py -e my-client -i input.xml -m strict

Specify output location:
    python3 redact.py -e my-client -i input.xml -o /tmp/clean.xml

Deanonymise (reverse) a previously-redacted document:
    python3 redact.py --reverse redacted/my-client/input.xml

For full help:
    python3 redact.py --help

DIRECTORY LAYOUT
================
    redactor/
    ├── redact.py              <- this file (CLI entry point)
    ├── lib/                   <- redaction logic
    ├── engagements/           <- per-engagement configs
    │   └── my-client/
    │       └── config.yaml
    └── redacted/              <- output goes here
        └── my-client/
            ├── input.xml
            └── input.xml.mapping  (if reversibility enabled)
"""

import argparse
import json
import sys
from pathlib import Path

from lib.config import (
    load_engagement, list_engagements, create_template, ConfigError
)
from lib.redactor import redact_text
from lib.reversibility import (
    build_mapping, save_mapping, load_mapping, deanonymise,
    prompt_password, ReversibilityError
)


# Resolve the project root relative to this script
SCRIPT_DIR = Path(__file__).resolve().parent
ENGAGEMENTS_DIR = SCRIPT_DIR / "engagements"
REDACTED_DIR = SCRIPT_DIR / "redacted"


def cmd_init(args) -> int:
    """Create a new engagement template."""
    try:
        path = create_template(ENGAGEMENTS_DIR, args.init)
        print(f"Created engagement template: {path}")
        print(f"\nEdit the config file to define what should be redacted,")
        print(f"then run:  python3 redact.py -e {args.init} -i <file>")
        return 0
    except ConfigError as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1


def cmd_list(args) -> int:
    """List all available engagements."""
    engagements = list_engagements(ENGAGEMENTS_DIR)
    if not engagements:
        print(f"No engagements configured in {ENGAGEMENTS_DIR}")
        print(f"\nCreate one with:  python3 redact.py --init <name>")
        return 0

    print(f"Configured engagements in {ENGAGEMENTS_DIR}:")
    for name in engagements:
        try:
            config = load_engagement(ENGAGEMENTS_DIR, name)
            print(f"  - {name}")
            print(f"      mode: {config.default_mode}, "
                  f"reversible: {config.reversible}, "
                  f"company_names: {len(config.company_names)}, "
                  f"domains: {len(config.domains)}")
            if config.notes:
                first_line = config.notes.split('\n')[0][:60]
                print(f"      notes: {first_line}...")
        except ConfigError as e:
            print(f"  - {name}  [ERROR: {e}]")
    return 0


def cmd_redact(args) -> int:
    """Redact a document."""
    # Load config
    try:
        config = load_engagement(ENGAGEMENTS_DIR, args.engagement)
    except ConfigError as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1

    # Determine input
    input_path = Path(args.input)
    if not input_path.exists():
        print(f"Error: input file not found: {input_path}", file=sys.stderr)
        return 1

    # Determine output path
    if args.output:
        output_path = Path(args.output)
    else:
        # Default: redacted/<engagement>/<filename>
        eng_output_dir = REDACTED_DIR / args.engagement
        eng_output_dir.mkdir(parents=True, exist_ok=True)
        output_path = eng_output_dir / input_path.name

    # Read input
    try:
        text = input_path.read_text(encoding='utf-8')
    except UnicodeDecodeError:
        print(f"Error: {input_path} is not a UTF-8 text file.", file=sys.stderr)
        print(f"This tool only supports text formats (XML, JSON, MD, TXT, etc).",
              file=sys.stderr)
        return 1

    mode = args.mode or config.default_mode

    if args.verbose:
        print(f"  engagement: {args.engagement}", file=sys.stderr)
        print(f"  mode: {mode}", file=sys.stderr)
        print(f"  input: {input_path} ({len(text)} chars)", file=sys.stderr)
        print(f"  output: {output_path}", file=sys.stderr)

    # Run redaction
    reversible = config.reversible and not args.no_reversibility
    result = redact_text(
        text,
        config,
        mode=mode,
        keep_originals=reversible,  # Only keep originals if we're going to save them
    )

    # Write output
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(result.redacted_text, encoding='utf-8')

    # Print summary
    print(f"Redacted {len(result.events)} items "
          f"({result.original_length} -> {result.redacted_length} chars)")
    if args.verbose:
        for category, count in sorted(result.summary().items()):
            print(f"  {category}: {count}", file=sys.stderr)

    # Save mapping if reversibility enabled
    if reversible and result.events:
        mapping_path = output_path.with_suffix(output_path.suffix + ".mapping")
        try:
            if args.password:
                password = args.password
            else:
                print("\nReversibility enabled - enter a password to encrypt "
                      "the mapping.")
                print("(This password lets you deanonymise later. Store it "
                      "somewhere safe.)")
                password = prompt_password("Mapping password: ")
                confirm = prompt_password("Confirm password: ")
                if password != confirm:
                    print("Error: passwords don't match", file=sys.stderr)
                    return 1

            mapping = build_mapping(result.events)
            save_mapping(mapping, mapping_path, password)
            print(f"  mapping: {mapping_path}")
        except ReversibilityError as e:
            print(f"Warning: could not save mapping: {e}", file=sys.stderr)

    # Save audit log if requested
    if args.audit:
        audit_path = output_path.with_suffix(output_path.suffix + ".audit.json")

        def sanitise_pattern_name(name: str) -> str:
            """Strip embedded original values from pattern names.

            Pattern names like 'company:Acme Corp' leak the original through
            the audit log. Reduce to category only so audit logs are shareable.
            """
            if name.startswith(("company:", "domain:")):
                return name.split(":", 1)[0]
            # custom:<rule_name> is fine because the rule_name is operator-chosen
            return name

        audit = {
            # Engagement name is included - if it contains identifiable
            # info, the operator should name the engagement neutrally
            # (e.g. "engagement-001" rather than "acme-pentest").
            "engagement": args.engagement,
            "mode": mode,
            # File names only (no directory path), so audit log doesn't
            # leak engagement name through the path.
            "input_file": input_path.name,
            "output_file": output_path.name,
            "original_length": result.original_length,
            "redacted_length": result.redacted_length,
            "total_redactions": len(result.events),
            "summary_by_category": result.summary(),
            "summary_by_pattern": {
                sanitise_pattern_name(k): v
                for k, v in result.by_pattern().items()
            },
            "events": [
                {
                    "pattern": sanitise_pattern_name(e.pattern_name),
                    "category": e.category,
                    "position": e.position,
                    "original_hash": e.original_hash,
                    "replacement": e.replacement,
                    # Deliberately NOT including original text in audit
                }
                for e in result.events
            ],
        }
        audit_path.write_text(json.dumps(audit, indent=2), encoding='utf-8')
        print(f"  audit: {audit_path}")

    print(f"\nOutput: {output_path}")
    return 0


def cmd_reverse(args) -> int:
    """Reverse (deanonymise) a previously-redacted document."""
    redacted_path = Path(args.reverse)
    if not redacted_path.exists():
        print(f"Error: file not found: {redacted_path}", file=sys.stderr)
        return 1

    # Look for mapping file
    mapping_path = redacted_path.with_suffix(redacted_path.suffix + ".mapping")
    if not mapping_path.exists():
        print(f"Error: mapping file not found: {mapping_path}", file=sys.stderr)
        print(f"Reversibility requires the .mapping file produced during redaction.",
              file=sys.stderr)
        return 1

    try:
        if args.password:
            password = args.password
        else:
            password = prompt_password("Mapping password: ")

        mapping = load_mapping(mapping_path, password)
    except ReversibilityError as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1

    redacted_text = redacted_path.read_text(encoding='utf-8')
    restored = deanonymise(redacted_text, mapping)

    # Output to file or stdout
    if args.output:
        output_path = Path(args.output)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(restored, encoding='utf-8')
        print(f"Restored to: {output_path}")
    else:
        sys.stdout.write(restored)

    return 0


def build_parser():
    """Build the argparse CLI parser."""
    parser = argparse.ArgumentParser(
        prog="redact.py",
        description="Redact sensitive information from documents.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python3 redact.py --init my-client          Create new engagement template
  python3 redact.py --list                    Show configured engagements
  python3 redact.py -e my-client -i doc.xml   Redact doc.xml using my-client config
  python3 redact.py -e my-client -i doc.xml -m strict -a
                                              Strict mode with audit log
  python3 redact.py --reverse redacted/my-client/doc.xml
                                              Deanonymise a previously-redacted file
""",
    )

    # Command actions (mutually exclusive)
    group = parser.add_mutually_exclusive_group(required=False)
    group.add_argument(
        "--init",
        metavar="NAME",
        help="Create a new engagement directory with a config template",
    )
    group.add_argument(
        "--list", "-l",
        action="store_true",
        help="List all configured engagements",
    )
    group.add_argument(
        "--reverse", "-r",
        metavar="FILE",
        help="Reverse (deanonymise) a previously-redacted file",
    )

    # Redaction options
    parser.add_argument(
        "--engagement", "-e",
        help="Engagement name (matches directory under engagements/)",
    )
    parser.add_argument(
        "--input", "-i",
        help="Input file to redact",
    )
    parser.add_argument(
        "--output", "-o",
        help="Output file (default: redacted/<engagement>/<filename>)",
    )
    parser.add_argument(
        "--mode", "-m",
        choices=["safe", "strict", "paranoid"],
        help="Redaction mode (overrides config default)",
    )
    parser.add_argument(
        "--no-reversibility",
        action="store_true",
        help="Skip saving the encrypted mapping (one-way redaction)",
    )
    parser.add_argument(
        "--audit", "-a",
        action="store_true",
        help="Save a JSON audit log of redactions",
    )
    parser.add_argument(
        "--password",
        help="Password for mapping encryption (otherwise prompts; passing on CLI is less secure)",
    )
    parser.add_argument(
        "--verbose", "-v",
        action="store_true",
        help="Verbose output",
    )

    return parser


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    # Ensure required directories exist
    ENGAGEMENTS_DIR.mkdir(parents=True, exist_ok=True)
    REDACTED_DIR.mkdir(parents=True, exist_ok=True)

    # Dispatch
    if args.init:
        return cmd_init(args)
    if args.list:
        return cmd_list(args)
    if args.reverse:
        return cmd_reverse(args)

    # Default: redaction
    if not args.engagement or not args.input:
        parser.error(
            "Need --engagement and --input for redaction.\n"
            "Or use --list to see engagements, --init to create one, "
            "--reverse to deanonymise."
        )

    return cmd_redact(args)


if __name__ == "__main__":
    sys.exit(main())
