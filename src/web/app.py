"""
NetShield - Integrated security assessment dashboard.
"""

from pathlib import Path
from types import MappingProxyType

from flask import (
    Flask,
    abort,
    jsonify,
    render_template,
    request,
)

from src.network.service import collect_configuration
from src.security.analyzer import analyze_device


ROOT_DIR = Path(__file__).resolve().parents[2]

FIXTURE_DIR = ROOT_DIR / "tests" / "fixtures" / "configs"

DEMO_DEVICES = MappingProxyType({
    "secure": {
        "label": "Secure router",
        "filename": "secure_router.txt",
        "ip_address": "192.0.2.1",
    },
    "mixed": {
        "label": "Mixed router",
        "filename": "mixed_router.txt",
        "ip_address": "192.0.2.3",
    },
    "insecure": {
        "label": "Insecure router",
        "filename": "insecure_router.txt",
        "ip_address": "192.0.2.2",
    },
    "incomplete": {
        "label": "Incomplete router",
        "filename": "incomplete_router.txt",
        "ip_address": "192.0.2.4",
    },
})


def run_assessment(device_id: str) -> dict:
    """Assess an approved demonstration configuration."""

    if device_id not in DEMO_DEVICES:
        abort(400, description="Unknown demonstration device.")

    device = DEMO_DEVICES[device_id]

    collection = collect_configuration(
        mode="offline",
        file_path=FIXTURE_DIR / device["filename"],
        ip_address=device["ip_address"],
        platform="Cisco IOS-XE",
    )

    assessment = analyze_device(
        collection["device_record"]
    )

    return {
        "collection_status": collection["status"],
        "assessment": assessment,
    }


def create_app() -> Flask:
    """Create the NetShield Flask application."""

    app = Flask(__name__)

    app.config.update(
        DEBUG=False,
        TESTING=False,
        MAX_CONTENT_LENGTH=16 * 1024,
    )

    @app.after_request
    def apply_security_headers(response):

        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cache-Control"] = "no-store"

        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "style-src 'self'; "
            "script-src 'none'; "
            "object-src 'none'; "
            "base-uri 'none'; "
            "frame-ancestors 'none'; "
            "form-action 'self'"
        )

        return response

    @app.get("/")
    def dashboard():

        device_id = request.args.get("device", "mixed")

        result = run_assessment(device_id)

        return render_template(
            "dashboard.html",
            devices=DEMO_DEVICES,
            selected=device_id,
            result=result,
            assessment=result["assessment"],
        )

    @app.get("/api/assessment/<device_id>")
    def assessment_api(device_id):

        return jsonify(run_assessment(device_id))

    @app.get("/health")
    def health():

        return jsonify({
            "application": "NetShield",
            "status": "healthy",
            "mode": "demonstration",
        })

    return app


app = create_app()
