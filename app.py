"""QuantumSeal LK – Streamlit entry point (three tabs)."""
from __future__ import annotations

import html

import pandas as pd
import streamlit as st

st.set_page_config(page_title="QuantumSeal LK", page_icon="🛡️", layout="wide")

from qs import agents, cbom, config, gemini_client, i18n, qr, registry, scanner, signing, verify  # noqa: E402

log = config.log

# --- Language and status ---------------------------------------------------------

with st.sidebar:
    lang = st.radio(
        "Language / භාෂාව / மொழி",
        options=list(i18n.LANGS),
        format_func=lambda k: i18n.LANGS[k],
        horizontal=True,
    )


def t(key: str, **kw) -> str:
    return i18n.t(key, lang, **kw)


gemini_lang = i18n.GEMINI_LANG[lang]


@st.cache_data(ttl=300, show_spinner=False)
def gemini_status() -> tuple[bool, str]:
    return gemini_client.ping()


@st.cache_resource(show_spinner=False)
def signing_mode() -> str:
    return signing.mode()


gemini_ok, gemini_reason = gemini_status()
mode = signing_mode()

with st.sidebar:
    st.subheader(t("status_title"))
    st.markdown(("🟢 " + t("status_gemini_ok")) if gemini_ok else ("⚪ " + t("status_gemini_off")))
    st.caption(f"{config.GEMINI_BACKEND} · {config.GEMINI_MODEL}" + ("" if gemini_ok else f" · {gemini_reason}"))
    st.markdown(("🟢 " + t("status_kms_ok")) if mode == "cloud" else ("⚪ " + t("status_kms_off")))
    st.caption(f"ML-DSA-65 · {pqc_backend}" if (pqc_backend := signing.pqc.BACKEND) else "")
    if mode == "cloud":
        st.success(t("mode_cloud"))
    st.divider()
    st.caption(t("privacy_note"))
    st.caption(t("agents_note"))

# --- Header ----------------------------------------------------------------------------

st.markdown(
    """
    <style>
    .block-container {padding-top: 2.2rem; padding-bottom: 3rem; max-width: 1280px;}
    [data-testid="stHeader"] {background: transparent;}
    [data-testid="stTab"] p {font-size: 1.12rem !important; font-weight: 600;}
    [data-testid="stTab"] {padding: 0.5rem 1rem;}
    .qs-tile {border: 1px solid; border-radius: 10px; padding: 12px 16px; min-height: 96px;}
    .qs-tile .lbl {font-size: 0.9rem; color: #3c4043;}
    .qs-tile .val {font-size: 2.2rem; font-weight: 700; line-height: 1.25;}
    .qs-hero h1 {font-size: 2.3rem; margin: 0; padding: 0; line-height: 1.2;}
    .qs-hero p {color: #5f6368; margin: 0.15rem 0 0.6rem 0; font-size: 1.02rem;}
    .qs-chip {display: inline-block; padding: 3px 11px; margin: 0 6px 6px 0; border-radius: 999px;
              font-size: 0.82rem; font-weight: 600; border: 1px solid;}
    </style>
    """,
    unsafe_allow_html=True,
)


def chip(text: str, colour: str) -> str:
    """Small status pill. Only used with our own fixed strings (never AI or user text)."""
    return (f"<span class='qs-chip' style='color:{colour};border-color:{colour}55;"
            f"background:{colour}12'>{text}</span>")


chips = [chip("ML-DSA-65 · NIST FIPS 204", "#0b5394"), chip("Gemini + ADK", "#1a73e8")]
chips.append(chip(t("mode_cloud") if mode == "cloud" else t("mode_local"),
                  "#1e8e3e" if mode == "cloud" else "#b06000"))
st.markdown(
    f"<div class='qs-hero'><h1>🛡️ QuantumSeal LK</h1><p>{t('app_tagline')}</p>{''.join(chips)}</div>",
    unsafe_allow_html=True,
)

VERDICT_STYLE = {  # one colour per verdict, used everywhere
    verify.GENUINE: "#1e8e3e",
    verify.TAMPERED: "#e37400",
    verify.REVOKED: "#c5221f",
    verify.UNKNOWN: "#5f6368",
    verify.INVALID_SIGNATURE: "#c5221f",
}
RISK_STYLE = {"low": "#1e8e3e", "medium": "#e37400", "high": "#c5221f"}


def card(text: str, colour: str) -> None:
    """Coloured banner. Only used with our own fixed strings (never AI or user text)."""
    st.markdown(
        f"<div style='border-left:8px solid {colour};background:{colour}18;padding:14px 18px;"
        f"border-radius:8px;font-size:1.4rem;font-weight:700;margin:10px 0'>{text}</div>",
        unsafe_allow_html=True,
    )


def nice_time(iso: str | None) -> str:
    """2026-12-10T15:23:56+00:00 -> 10 Dec 2026, 15:23 UTC (falls back to the raw value)."""
    from datetime import datetime
    try:
        return datetime.fromisoformat(iso).strftime("%d %b %Y, %H:%M UTC")
    except (TypeError, ValueError):
        return iso or ""


def read_upload(upload, limit: int) -> bytes | None:
    if upload is None:
        return None
    if upload.size > limit:
        st.error(t("file_too_big", limit=f"{limit // 1024} KB" if limit < 2**20 else f"{limit // 2**20} MB"))
        return None
    return upload.getvalue()


tab_officer, tab_head, tab_citizen = st.tabs([t("tab_officer"), t("tab_head"), t("tab_citizen")])

# =============================================================================
# Officer: Quantum Readiness Scanner
# =============================================================================
with tab_officer:
    st.write(t("officer_intro"))
    c1, c2 = st.columns(2)
    with c1:
        cert_up = st.file_uploader(t("scan_input_cert"), type=["pem", "crt", "cer", "der"], key="cert_up")
        with st.expander(t("scan_remote_header")):
            authorised = st.checkbox(t("scan_authorised"), key="scan_auth")
            h1, h2 = st.columns([3, 1])
            host = h1.text_input(t("scan_host"), value="localhost", disabled=not authorised)
            port = h2.number_input(t("scan_port"), 1, 65535, 443, disabled=not authorised)
    with c2:
        snippet = st.text_area(t("scan_input_text"), height=150, key="snippet")
        text_up = st.file_uploader(t("scan_input_textfile"), key="text_up")

    if st.button(t("scan_button"), type="primary", key="scan_btn"):
        findings: list[scanner.Finding] = []
        certs: list[dict] = []
        targets: list[str] = []
        errors: list[str] = []
        cert_bytes = read_upload(cert_up, config.MAX_UPLOAD_BYTES)
        if cert_bytes:
            try:
                f, c = scanner.scan_certificate_bytes(cert_bytes, cert_up.name)
                findings += f
                certs += c
                targets.append(cert_up.name)
            except Exception as exc:
                errors.append(t("scan_parse_failed", error=str(exc)[:200]))
        text_sources = []
        if snippet.strip():
            if len(snippet.encode()) > config.MAX_TEXT_BYTES:
                errors.append(t("file_too_big", limit="200 KB"))
            else:
                text_sources.append(("pasted snippet", snippet))
        text_bytes = read_upload(text_up, config.MAX_TEXT_BYTES)
        if text_bytes:
            try:
                text_sources.append((text_up.name, text_bytes.decode("utf-8")))
            except UnicodeDecodeError:
                errors.append(t("bad_file_type"))
        for name, text in text_sources:
            findings += scanner.scan_text(text, name)
            targets.append(name)
        if authorised and host.strip():
            try:
                f, c = scanner.scan_tls_endpoint(host, int(port))
                findings += f
                certs += c
                targets.append(f"{host}:{port}")
            except Exception as exc:
                errors.append(t("scan_fetch_failed", target=f"{host}:{port}", error=type(exc).__name__))
        for e in errors:
            st.error(e)
        if not targets:
            if not errors:
                st.info(t("scan_no_input"))
            st.session_state.pop("scan", None)
        else:
            st.session_state["scan"] = {
                "findings": findings,
                "certs": certs,
                "target": ", ".join(targets),
            }
            st.session_state.pop("scan_explanation", None)
            log.info("event=scan_done findings=%d", len(findings))

    scan = st.session_state.get("scan")
    if scan:
        findings = scan["findings"]
        score = scanner.readiness_score(findings)
        s1, s2, s3, s4 = st.columns(4)
        score_colour = ("#5f6368" if score is None else "#c5221f" if score < 40
                        else "#e37400" if score < 70 else "#1e8e3e")
        counts = scanner.summary(findings)["counts"]

        def tile(col, label: str, value: str, colour: str, tip: str = "") -> None:
            """Result tile. Only used with our own fixed strings and numbers."""
            col.markdown(
                f"<div class='qs-tile' title='{html.escape(tip, quote=True)}' "
                f"style='border-color:{colour}55;background:{colour}10'>"
                f"<div class='lbl'>{label}</div><div class='val' style='color:{colour}'>{value}</div></div>",
                unsafe_allow_html=True,
            )

        tile(s1, t("score_label"), ("–" if score is None else str(score))
             + "<span style='font-size:1.05rem;color:#5f6368'> / 100</span>", score_colour, t("score_help"))
        tile(s2, t("cat_quantum_vulnerable"), str(counts[scanner.QV]), "#e37400")
        tile(s3, t("cat_classically_weak"), str(counts[scanner.WEAK]), "#c5221f")
        tile(s4, t("cat_quantum_safe"), str(counts[scanner.SAFE]), "#1e8e3e")
        st.write("")

        st.subheader(t("findings_title"))
        if not findings:
            st.info(t("no_findings"))
        else:
            order = {scanner.WEAK: 0, scanner.QV: 1, scanner.SAFE: 2}
            rows = sorted(findings, key=lambda f: order[f.category])
            st.dataframe(
                pd.DataFrame([{
                    t("col_category"): t("cat_" + f.category),
                    t("col_algorithm"): f.algorithm,
                    t("col_where"): f"{f.source} · {f.location}",
                    t("col_fix"): f.recommendation,
                } for f in rows]),
                hide_index=True, width="stretch",
                column_config={
                    t("col_category"): st.column_config.TextColumn(width="medium"),
                    t("col_algorithm"): st.column_config.TextColumn(width="small"),
                    t("col_where"): st.column_config.TextColumn(width="medium"),
                    t("col_fix"): st.column_config.TextColumn(width="large"),
                },
            )
        st.download_button(
            t("cbom_download"),
            data=cbom.cbom_json(findings, scan["certs"], scan["target"]),
            file_name="quantumseal-cbom.cdx.json",
            mime="application/json",
        )

        st.subheader(t("explain_title"))
        if findings and st.button(t("explain_button"), key="explain_btn", type="primary"):
            if not gemini_ok:
                st.info(t("gemini_unavailable"))
            else:
                with st.spinner(t("thinking")):
                    try:
                        st.session_state["scan_explanation"] = agents.explain_scan(
                            [f.to_dict() for f in findings], score, gemini_lang)
                    except Exception as exc:
                        log.warning("Explainer failed: %s", type(exc).__name__)
                        st.warning(t("gemini_unavailable"))
        if st.session_state.get("scan_explanation"):
            st.markdown(st.session_state["scan_explanation"])

# =============================================================================
# Head of office: sign and revoke
# =============================================================================
with tab_head:
    st.write(t("head_intro"))
    with st.form("sign_form", clear_on_submit=False):
        doc_up = st.file_uploader(t("sign_upload"), type=["pdf", "png", "jpg", "jpeg", "txt"], key="sign_up")
        f1, f2, f3 = st.columns(3)
        office = f1.text_input(t("sign_office"), value="Ministry of Digital Economy (DEMO)")
        title = f2.text_input(t("sign_title"))
        ref_no = f3.text_input(t("sign_ref"))
        submitted = st.form_submit_button(t("sign_button"), type="primary")
    if submitted:
        data = read_upload(doc_up, config.MAX_UPLOAD_BYTES)
        if not data or not office.strip() or not title.strip() or not ref_no.strip():
            st.error(t("sign_missing"))
        else:
            try:
                signed = signing.sign_document(data, office[:120], title[:200], ref_no[:60])
                st.session_state["last_signed"] = signed
            except Exception as exc:
                log.warning("Signing failed: %s", type(exc).__name__)
                st.error(t("error_generic") + f" ({type(exc).__name__})")

    signed = st.session_state.get("last_signed")
    if signed:
        st.success(t("sign_done", doc_id=signed.doc_id))
        seal_png = qr.make_seal_png(signed.doc_id, signed.sha256, signed.payload["office"])
        a, b = st.columns([1, 2])
        a.image(seal_png, width=260)
        with b:
            st.download_button(t("seal_download"), seal_png, file_name=f"{signed.doc_id}-seal.png", mime="image/png")
            st.info(t("seal_note"))
            st.caption(f"SHA-256: `{signed.sha256}`")
            st.caption(f"Key: `{signed.key_version}` · signature {len(signed.signature_b64) * 3 // 4} bytes")

    st.subheader(t("issued_title"))
    records = registry.list_records()
    if not records:
        st.caption(t("issued_none"))
    for rec in records:
        p = rec["payload_obj"]
        r1, r2, r3, r4 = st.columns([2, 4, 2, 2])
        r1.markdown(f"**{rec['doc_id']}**")
        r2.write(f"{p['title']} · {p['ref_no']}  \n{p['office']} · {p['issued_at'][:10]}")
        r3.write(t("revoked_label") if rec["revoked"] else t("active_label"))
        if not rec["revoked"]:
            pending = st.session_state.get("revoke_pending") == rec["doc_id"]
            if not pending and r4.button(t("revoke_button"), key=f"rv_{rec['doc_id']}"):
                st.session_state["revoke_pending"] = rec["doc_id"]
                st.rerun()
            if pending and r4.button(t("revoke_confirm", doc_id=rec["doc_id"]), key=f"rvc_{rec['doc_id']}", type="primary"):
                registry.revoke(rec["doc_id"])
                log.info("event=document_revoked doc_id=%s", rec["doc_id"])
                st.session_state.pop("revoke_pending", None)
                st.rerun()

# =============================================================================
# Citizen: verify a document, check a suspicious notice
# =============================================================================
with tab_citizen:
    st.subheader("🔎 " + t("verify_title"))
    st.write(t("verify_intro"))
    v1, v2 = st.columns(2)
    vdoc = v1.file_uploader(t("verify_upload_doc"), type=["pdf", "png", "jpg", "jpeg", "txt"], key="vdoc")
    vqr = v2.file_uploader(t("verify_upload_qr"), type=["png", "jpg", "jpeg"], key="vqr")
    vid = v2.text_input(t("verify_or_id"), key="vid")

    if st.button(t("verify_button"), type="primary", key="verify_btn"):
        st.session_state.pop("verify_result", None)
        st.session_state.pop("verify_explanation", None)
        doc_bytes = read_upload(vdoc, config.MAX_UPLOAD_BYTES)
        doc_id, qr_sha = None, None
        qr_bytes = read_upload(vqr, config.MAX_UPLOAD_BYTES)
        if qr_bytes:
            parsed = qr.parse_payload(qr.decode_qr_image(qr_bytes) or "")
            if parsed:
                doc_id, qr_sha = parsed
            elif not vid.strip():
                st.warning(t("qr_not_found"))
        if not doc_id and vid.strip():
            doc_id = vid.strip()
        if not doc_bytes:
            st.error(t("verify_need_file"))
        elif not doc_id:
            st.error(t("verify_need_id"))
        else:
            st.session_state["verify_result"] = verify.verify_document(
                doc_id, signing.sha256_hex(doc_bytes), qr_sha)
            st.session_state["verify_qr_sha"] = qr_sha

    result = st.session_state.get("verify_result")
    if result:
        card(t("verdict_" + result.verdict), VERDICT_STYLE[result.verdict])
        if result.office:
            st.write(f"**{result.title}** · {result.ref_no}  \n{result.office} · {nice_time(result.issued_at)}")
        for note in result.notes:
            st.caption(note)
        if "verify_explanation" not in st.session_state and gemini_ok:
            with st.spinner(t("thinking")):
                try:
                    st.session_state["verify_explanation"] = agents.explain_verdict(
                        result, gemini_lang, st.session_state.get("verify_qr_sha"))
                except Exception as exc:
                    log.warning("Verifier agent failed: %s", type(exc).__name__)
                    st.session_state["verify_explanation"] = ""
        if st.session_state.get("verify_explanation"):
            st.markdown(st.session_state["verify_explanation"])
        else:
            st.caption("ℹ️ " + t("gemini_unavailable"))
        with st.expander(t("verify_details")):
            st.json({k: v for k, v in result.to_dict().items() if v})

    st.divider()
    st.subheader("📱 " + t("scam_title"))
    st.write(t("scam_intro"))
    n1, n2 = st.columns(2)
    nimg = n1.file_uploader(t("scam_upload"), type=["png", "jpg", "jpeg"], key="nimg")
    ntext = n2.text_area(t("scam_paste"), height=120, key="ntext")
    if st.button(t("scam_button"), type="primary", key="scam_btn"):
        st.session_state.pop("scam_report", None)
        img = read_upload(nimg, config.MAX_UPLOAD_BYTES)
        if not img and not ntext.strip():
            st.error(t("scam_need_input"))
        elif not gemini_ok:
            st.error(t("scam_needs_gemini"))
        else:
            with st.spinner(t("thinking")):
                try:
                    mime = "image/png" if (nimg and nimg.name.lower().endswith(".png")) else "image/jpeg"
                    st.session_state["scam_report"] = agents.triage_scam(
                        image=(img, mime) if img else None,
                        pasted_text=ntext[: config.MAX_TEXT_BYTES],
                        lang_name=gemini_lang,
                    )
                except Exception as exc:
                    log.warning("Scam triage failed: %s", type(exc).__name__)
                    st.warning(t("scam_needs_gemini"))

    rep = st.session_state.get("scam_report")
    if rep:
        st.caption(t("redacted_n", n=rep["redacted_count"]))
        level = rep["risk_level"] if rep["risk_level"] in RISK_STYLE else "medium"
        card(t("risk_" + level), RISK_STYLE[level])
        k1, k2 = st.columns(2)
        with k1:
            st.markdown(f"**{t('reasons')}**")
            for r in rep["reasons"]:
                st.markdown(f"- {r}")
        with k2:
            st.markdown(f"**{t('red_flags')}**")
            for r in rep["red_flags_found"]:
                st.markdown(f"- {r}")
        st.markdown(f"**{t('advice')}**")
        st.markdown(rep["advice"])
        if rep.get("links"):
            st.markdown(f"**{t('links_found')}**")
            for link in rep["links"]:
                st.code(link["url"] + ("  ✅ gov.lk" if link["gov_lk"] else "  ⚠️ not gov.lk"), language=None)
    st.info("ℹ️ " + t("scam_disclaimer"))
