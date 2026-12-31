"""Words the portal must not use, and claims it must not make."""

from __future__ import annotations

import re
from pathlib import Path

from regaudit_portal.engine import RELEASE_FILES_SHA256

_TEXT_FILES = [
    *(
        p
        for p in (Path(__file__).parents[1] / "regaudit_portal" / "static").glob("*")
        if p.is_file() and p.suffix != ".png"  # the logo is a picture, not text
    ),
    *(Path(__file__).parents[1] / "regaudit_portal").glob("*.py"),
    Path(__file__).parents[1] / "README.md",
    Path(__file__).parents[1] / "SECURITY.md",
]


def _portal_text() -> str:
    return "\n".join(path.read_text() for path in _TEXT_FILES if path.name != "demo.py")


def test_the_portal_never_calls_what_it_does_an_audit():
    # "regaudit-fhe", "audit_run_id" and other names are not the word; the word on its own is.
    assert not re.search(r"\baudit(s|ed|ing|or|ors)?\b", _portal_text(), re.IGNORECASE)


def test_the_portal_makes_no_claim_of_certification_assurance_approval_or_proof_of_encryption():
    # The approved limitation text says "security guarantees requiring them", which is a warning, not a claim.
    # (In engine.py the sentence is split over two string literals, hence the optional quote and space.)
    text = re.sub(r'security[\s"]*guarantees requiring them', "", _portal_text().lower())
    for phrase in (
        "certified", "production assurance", "production-ready", "regulator approved", "approved by a regulator",
        "guarantee", "fhe execution is proven", "proves encryption", "authoritative revocation",
    ):  # fmt: skip
        assert phrase not in text, phrase
    for match in re.finditer(r"certification", text):
        assert text[max(0, match.start() - 24) : match.start()].endswith("not a regulatory "), text[
            match.start() - 40 : match.end()
        ]


README = Path(__file__).parents[1] / "README.md"
_STATIC = Path(__file__).parents[1] / "regaudit_portal" / "static"


def test_the_readme_starts_with_what_a_first_time_user_needs():
    text = README.read_text()
    before, _, rest = text.partition("## Try it in five minutes with synthetic data")
    assert "## Before you start" in before and rest
    for needed in (
        "separate small local app",
        "does not describe it",
        "Mac or a Linux computer",
        "Windows is not supported",
        "python3 --version",
        "Python 3.10",
        "drag the `portal` folder",
        "The page works only while the portal is running",
        "the administrator starts it",
        "Keeping it running",
        "https://github.com/BAder82t/regaudit-fhe",
        "Download ZIP",
        "or from your administrator",
        "~/portal-demo/sample-reports",
    ):
        assert needed in before, needed
    assert "nohup" not in before, "the command to keep it running comes after the install steps"
    for needed in (
        "Cmd+Shift+G",
        "Ctrl+L",
        "/Users/YOURNAME/portal-demo/sample-reports",
        "/home/YOURNAME/portal-demo/sample-reports",
        "drag a file onto the page",
    ):
        assert needed in rest, needed
    assert text.count("Windows is not supported") == 1, "said once, at the top"


def test_the_readme_gives_the_keep_it_running_command_after_the_environment_exists():
    text = README.read_text()
    created, installed = text.index("python3 -m venv .venv"), text.index(".venv/bin/pip install .")
    keeping = text.index("## Keeping it running")
    assert created < installed < keeping
    assert text.index("nohup .venv/bin/regaudit-portal serve", keeping) > keeping
    assert text.count("nohup") == 1 and "kill $(cat portal.pid)" in text[keeping:]


def test_the_readme_says_what_to_do_if_the_virtual_environment_step_fails_without_claiming_a_test():
    text = README.read_text()
    step = text[text.index("2. Create a private Python environment") :].split("\n", 1)[0]
    assert "ensurepip" in step and "python3-venv" in step and "installed first" in step
    assert "`sudo apt install python3-venv`" in step and "Debian and Ubuntu" in step
    assert "Other systems need the equivalent package from their package manager" in step
    assert "tested" not in step.lower()


def test_the_readme_says_honestly_what_the_engine_check_covers_and_what_it_does_not():
    text = README.read_text()
    for said in (
        "refuses, rather than skips, a symbolic link",
        "`__pycache__` folder that is not a regular `.pyc` file",
        "bytecode cache at a new private folder",
        "no compiled `.pyc` file next to the engine's source is ever loaded",
        "`.pth` files",
        "the libraries the engine uses",
        "the portal's own files",
        "The check does not cover everything",
        "immediately before the engine's verify is called, and again immediately after it returns",
        "logged once when it starts failing and once when it recovers",
        "removed when the portal exits normally, on Ctrl-C and on SIGTERM",
        "killed hard (SIGKILL)",
        "It stops cleanly and prints one line",
        "which stops it as cleanly as Ctrl-C does",
    ):
        assert said in text, said


def test_the_readme_says_the_engine_label_covers_installed_source_files_only():
    text = README.read_text()
    assert "installed source files" in text
    assert "not a defence against a tampered environment" in text
    assert "does not show which code is actually running" in text
    assert "identical to the published 0.2.1 release" in text
    assert RELEASE_FILES_SHA256 in text


def test_the_readme_says_verifier_id_matters_for_reports_that_name_an_audience():
    text = README.read_text()
    assert "names no audience is not refused for this reason" in text
    assert "high-assurance" in text and "every one of them is refused" not in text


def test_the_size_limit_is_called_1_mb_everywhere_and_never_1_mib():
    assert "MiB" not in _portal_text()
    assert "1 MB" in README.read_text() and "1 MB" in (_STATIC / "app.js").read_text()


def test_the_readme_describes_the_welcome_screen_the_standard_location_and_what_a_launcher_can_rely_on():
    text = README.read_text()
    welcome = text[text.index("## The welcome screen") : text.index("## Reading the result")]
    for said in (
        "The first screen offers three choices",
        "**Try a sample report.**",
        "**Verify your own report.**",
        "**Administrator setup.**",
        "chosen from the list and never uploaded",
        "a separate demonstration policy that is used for these samples only, selected by their id",
        "synthetic demonstration made with made-up data and a demonstration trust list",
        "`synthetic_demonstration: true`",
        "DEMO-ONLY synthetic issuer",
        "no private key: the key that signed the samples was thrown away",
        "Verification of your own reports is not set up yet. An administrator has to set up trust first.",
        "is checked against the trust list in the portal's configuration, never with the separate policy for the "
        "bundled samples",
        "With customer trust that is the administrator's trust, so a demonstration key is never taken for a trusted "
        "issuer.",
        "It creates nothing and changes nothing, and it never accepts or shows a signing key",
        "only as `~/...`, and never on the verification pages",
        "Making the trust list still needs a command run outside the browser",
        "The browser can prepare a setup plan, but it cannot create or change the trust list.",
        "For anything missing or failing it says what is missing, why it matters and the one next step",
        "`~/Library/Application Support/Evidence Verification Portal/portal-config.json`",
        "`~/.config/evidence-verification-portal/portal-config.json`",
        "welcome mode: the samples work and your own reports are not set up",
        "`--config` always overrides the standard location",
        "never creates that folder, or anything in it, by itself",
        "`regaudit-portal serve --port 0`",
        "portal-listening url=http://127.0.0.1:PORT/ mode=MODE",
        "`ready`",
        "`welcome`",
        "`needs-attention`",
        "`unavailable`",
        "SIGTERM",
        "if the engine is not the recognised release, none of them is offered",
    ):
        assert said in welcome, said


def test_the_security_document_says_how_the_samples_and_the_setup_page_are_kept_apart_from_real_trust():
    text = (README.parent / "SECURITY.md").read_text()
    for said in (
        "checked against a demonstration trust list, by their id from a list, with a policy that is used for nothing else",
        "so a demonstration key is never taken for a trusted issuer",
        "In a demonstration configuration every result is labelled",
        "Every sample result is labelled a synthetic demonstration",
        "no private key",
        "The administrator setup page only reads",
        "never accepts or shows a signing key",
        "never creates the per-user configuration folder by itself",
    ):
        assert said in text, said


def test_the_readme_and_the_security_document_describe_administrator_setup_and_what_stays_manual():
    readme = README.read_text()
    section = readme[
        readme.index("### Guided administrator setup") : readme.index("### Running these commands")
    ]
    for said in (
        "It writes nothing, keeps nothing and enrols nothing",
        "It refuses anything that looks like a private key and does not show it back",
        "It shows no fingerprint, on purpose",
        "It refuses unless each one equals the fingerprint computed from the key in the plan",
        "It enrols keys with the same code as `regaudit-fhe trust add`",
        "The plan never chooses where files go",
        "Nothing is ever removed, revoked or replaced",
        "What stays manual",
        "says nothing about who made the plan",
        "never from the plan or from this computer",
        "does not authenticate the trust list",
    ):
        assert said in section, said
    security = (README.parent / "SECURITY.md").read_text()
    part = security[
        security.index("## Administrator setup") : security.index("## Reporting a problem")
    ]
    for said in (
        "No page or request can write, change or enrol trust",
        "The portal process never loads the code that applies a plan",
        "There is no option, setting or file that skips the typed fingerprint",
        "This adds no privilege",
        "It does not authenticate the administrator",
        "does not add the protections that the limitation above says published v0.2.1 lacks",
        "stay manual",
    ):
        assert said in part, said
    for text in (section, part):
        # The exact demonstration label has a dash of its own; no other text in these sections does.
        text = text.replace("DEMONSTRATION \u2014 NOT CUSTOMER-TRUSTED", "")
        assert "\u2014" not in text and "owner" not in text.lower() and "round" not in text.lower()


def test_the_docs_describe_the_explicit_trust_mode_the_label_and_the_limit_of_demo_setup_keys():
    for text in (README.read_text(), (README.parent / "SECURITY.md").read_text()):
        for said in (
            "Demonstration trust is kept apart from customer trust.",
            "The mode is an explicit setting in the configuration, `trust_mode`",
            "recognised by its exact fingerprint, never by a file name, issuer name or key id.",
            'A trust list that holds it is used only with `"trust_mode": "demonstration"`.',
            "or with no `trust_mode`",
            "the configuration is refused",
            "A changed key is",
            "the bundled samples are `INVALID` against it",
            "labels every result and every saved result `DEMONSTRATION \u2014 NOT CUSTOMER-TRUSTED`",
            "next to the verifier's own verdict and reason codes",
            "Known limit: earlier versions of `demo-setup` made new keys each time, and nothing can tell those keys "
            "apart from real keys.",
            "This applies only to folders made by those earlier versions.",
        ):
            assert said in text, said
        assert "whatever the setting says" not in text
        assert "is still accepted for verification" not in text
        assert "key or name" not in text and "keys or names" not in text
    readme = README.read_text()
    assert "`demonstration` (the trust list is a demonstration" in readme
    assert 'It always writes `"trust_mode": "customer"`' in readme


def test_the_docs_hold_no_sentence_that_a_demonstration_portal_makes_false_and_no_bullet_twice():
    readme = README.read_text()
    security = (README.parent / "SECURITY.md").read_text()
    for text in (readme, security):
        assert "never against the demonstration's" not in text
        assert "checked against the administrator's policy, never" not in text
    bullets = [line for line in readme.splitlines() if line.startswith("- ")]
    assert len(bullets) == len(set(bullets)), [b for b in bullets if bullets.count(b) > 1]
    assert "- It refuses the portal's demonstration keys." not in readme


def test_the_docs_say_which_ids_that_look_like_secret_bytes_are_refused_and_why_the_others_are_not():
    said = (
        "A key id, verifier id or fingerprint that is the private key of one of the plan's own public keys is refused. "
        "Other ids made of hexadecimal or base64 characters are accepted, because an id derived from a key's "
        "fingerprint looks exactly like random secret bytes."
    )
    assert said in README.read_text()
