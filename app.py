import os
import re
import secrets
import shutil
import sqlite3
import hashlib
import base64
import io
import html
import pyotp
import qrcode
import requests
from cryptography.fernet import Fernet, InvalidToken

import click
from datetime import UTC, datetime, timedelta
from functools import wraps
from hmac import compare_digest
from urllib.parse import urlencode
from PIL import (
    Image,
    ImageOps,
    UnidentifiedImageError,
)
from reportlab.lib import colors
from reportlab.lib.enums import TA_RIGHT
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import (
    ParagraphStyle,
    getSampleStyleSheet,
)
from reportlab.lib.units import inch
from reportlab.platypus import (
    Image as ReportLabImage,
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)
from flask import (
    Flask,
    Response,
    abort,
    flash,
    jsonify,
    redirect,
    render_template,
    request,
    send_from_directory,
    session,
    url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

from dotenv import load_dotenv
from website_content import (
    ANNOUNCEMENT_THEMES, announcement_status, article_display_status,
    article_publication, eastern_display, eastern_input, eastern_input_to_utc,
    public_article_sql, scheduled_article_sql, safe_link, sanitize_article_html,
    utc_now,
)

from email_service import (
    EmailConfigurationError,
    EmailDeliveryError,
    send_admin_invitation_email,
    send_admin_password_changed_email,
    send_admin_password_reset_email,
    send_contact_email,
)

load_dotenv()

app = Flask(__name__)

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
DATABASE_PATH = os.environ.get(
    "TESTA_DATABASE_PATH",
    os.path.join(BASE_DIR, "testa_roofing.db"),
)

# =========================================================
# APPLICATION CONFIGURATION
# =========================================================

app.config["SECRET_KEY"] = os.environ.get(
    "TESTA_SECRET_KEY",
    "local-development-key-change-before-deployment",
)

app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = os.environ.get(
    "TESTA_ENV",
    "development",
).lower() == "production"
app.config["MAX_CONTENT_LENGTH"] = 25 * 1024 * 1024

# =========================================================
# QUICKBOOKS ONLINE CONFIGURATION
# =========================================================

QUICKBOOKS_CLIENT_ID = os.environ.get(
    "QUICKBOOKS_CLIENT_ID",
    "",
).strip()

QUICKBOOKS_CLIENT_SECRET = os.environ.get(
    "QUICKBOOKS_CLIENT_SECRET",
    "",
).strip()

QUICKBOOKS_REDIRECT_URI = os.environ.get(
    "QUICKBOOKS_REDIRECT_URI",
    "",
).strip()

QUICKBOOKS_ENVIRONMENT = os.environ.get(
    "QUICKBOOKS_ENVIRONMENT",
    "sandbox",
).strip().lower()

QUICKBOOKS_TOKEN_ENCRYPTION_KEY = os.environ.get(
    "QUICKBOOKS_TOKEN_ENCRYPTION_KEY",
    "",
).strip()

QUICKBOOKS_ACCOUNTING_SCOPE = (
    "com.intuit.quickbooks.accounting"
)

QUICKBOOKS_CUSTOMER_IMPORT_BATCH_SIZE = 100

QUICKBOOKS_DISCOVERY_URLS = {
    "sandbox": (
        "https://developer.api.intuit.com/"
        ".well-known/openid_sandbox_configuration/"
    ),
    "production": (
        "https://developer.api.intuit.com/"
        ".well-known/openid_configuration/"
    ),
}

QUICKBOOKS_API_BASE_URLS = {
    "sandbox": (
        "https://sandbox-quickbooks.api.intuit.com"
    ),
    "production": (
        "https://quickbooks.api.intuit.com"
    ),
}

# Website uploads must live on the same persistent disk as SQLite, not in
# the deployed application's static directory (which Render replaces).
# Keep the existing public URLs and legacy static files working.
WEBSITE_UPLOAD_ROOT = os.path.join(
    os.path.dirname(os.path.abspath(DATABASE_PATH)),
    "website_uploads",
)
LEGACY_WEBSITE_UPLOAD_ROOT = os.path.join(BASE_DIR, "static", "uploads")
PROJECT_UPLOAD_ROOT = os.path.join(WEBSITE_UPLOAD_ROOT, "projects")
ALLOWED_IMAGE_EXTENSIONS = {"jpg", "jpeg", "png", "webp"}
HOMEPAGE_HERO_UPLOAD_ROOT = os.path.join(WEBSITE_UPLOAD_ROOT, "homepage_hero")
MAX_HOMEPAGE_HERO_SLIDES = 5
LEARNING_UPLOAD_ROOT = os.path.join(WEBSITE_UPLOAD_ROOT, "learning_center")

WORK_ORDER_UPLOAD_ROOT = os.path.join(
    os.path.dirname(
        DATABASE_PATH
    ),
    "work_order_uploads",
)

WORK_ORDER_PHOTO_MAX_DIMENSION = 2000
WORK_ORDER_PHOTO_THUMBNAIL_DIMENSION = 450
WORK_ORDER_PHOTO_JPEG_QUALITY = 82
WORK_ORDER_PHOTO_MAX_FILES_PER_UPLOAD = 10

# =========================================================
# QUICKBOOKS ONLINE HELPERS
# =========================================================


class QuickBooksConfigurationError(RuntimeError):
    """Raised when QuickBooks configuration is incomplete."""


class QuickBooksOAuthError(RuntimeError):
    """Raised when a QuickBooks OAuth operation fails."""


def validate_quickbooks_configuration():
    missing_settings = []

    if not QUICKBOOKS_CLIENT_ID:
        missing_settings.append(
            "QUICKBOOKS_CLIENT_ID"
        )

    if not QUICKBOOKS_CLIENT_SECRET:
        missing_settings.append(
            "QUICKBOOKS_CLIENT_SECRET"
        )

    if not QUICKBOOKS_REDIRECT_URI:
        missing_settings.append(
            "QUICKBOOKS_REDIRECT_URI"
        )

    if not QUICKBOOKS_TOKEN_ENCRYPTION_KEY:
        missing_settings.append(
            "QUICKBOOKS_TOKEN_ENCRYPTION_KEY"
        )

    if missing_settings:
        raise QuickBooksConfigurationError(
            (
                "Missing QuickBooks configuration: "
                + ", ".join(missing_settings)
            )
        )

    if (
        QUICKBOOKS_ENVIRONMENT
        not in QUICKBOOKS_DISCOVERY_URLS
    ):
        raise QuickBooksConfigurationError(
            (
                "QUICKBOOKS_ENVIRONMENT must be "
                "'sandbox' or 'production'."
            )
        )

    try:
        Fernet(
            QUICKBOOKS_TOKEN_ENCRYPTION_KEY.encode(
                "utf-8"
            )
        )

    except (ValueError, TypeError) as exc:
        raise QuickBooksConfigurationError(
            (
                "QUICKBOOKS_TOKEN_ENCRYPTION_KEY "
                "is not a valid Fernet key."
            )
        ) from exc


def get_quickbooks_token_cipher():
    validate_quickbooks_configuration()

    return Fernet(
        QUICKBOOKS_TOKEN_ENCRYPTION_KEY.encode(
            "utf-8"
        )
    )


def encrypt_quickbooks_value(value):
    if not value:
        return None

    encrypted_value = (
        get_quickbooks_token_cipher()
        .encrypt(
            value.encode("utf-8")
        )
        .decode("utf-8")
    )

    return encrypted_value


def decrypt_quickbooks_value(value):
    if not value:
        return None

    try:
        decrypted_value = (
            get_quickbooks_token_cipher()
            .decrypt(
                value.encode("utf-8")
            )
            .decode("utf-8")
        )

    except InvalidToken as exc:
        raise QuickBooksOAuthError(
            (
                "Stored QuickBooks authorization "
                "information could not be decrypted."
            )
        ) from exc

    return decrypted_value


def get_quickbooks_discovery_document():
    validate_quickbooks_configuration()

    discovery_url = (
        QUICKBOOKS_DISCOVERY_URLS[
            QUICKBOOKS_ENVIRONMENT
        ]
    )

    try:
        response = requests.get(
            discovery_url,
            headers={
                "Accept": "application/json",
            },
            timeout=10,
        )

        response.raise_for_status()

        discovery_document = response.json()

    except (
        requests.RequestException,
        ValueError,
    ) as exc:
        raise QuickBooksOAuthError(
            (
                "Unable to retrieve the Intuit "
                "OAuth discovery document."
            )
        ) from exc

    required_fields = (
        "authorization_endpoint",
        "token_endpoint",
        "revocation_endpoint",
    )

    missing_fields = [
        field
        for field in required_fields
        if not discovery_document.get(field)
    ]

    if missing_fields:
        raise QuickBooksOAuthError(
            (
                "The Intuit OAuth discovery document "
                "did not contain all required endpoints."
            )
        )

    return discovery_document

def save_quickbooks_connection(
    realm_id,
    access_token,
    refresh_token,
    access_token_expires_in,
    refresh_token_expires_in=None,
):
    admin_user = get_current_admin_user()

    now_datetime = datetime.now(UTC)

    access_token_expires_at = (
        now_datetime
        + timedelta(
            seconds=int(
                access_token_expires_in
            )
        )
    )

    refresh_token_expires_at = None

    if refresh_token_expires_in:
        refresh_token_expires_at = (
            now_datetime
            + timedelta(
                seconds=int(
                    refresh_token_expires_in
                )
            )
        )

    connection = get_db_connection()

    connection.execute(
        """
        INSERT INTO quickbooks_connection (
            id,
            environment,
            realm_id_encrypted,
            access_token_encrypted,
            refresh_token_encrypted,
            access_token_expires_at,
            refresh_token_expires_at,
            connected_at,
            updated_at,
            connected_by
        )
        VALUES (
            1, ?, ?, ?, ?, ?, ?, ?, ?, ?
        )

        ON CONFLICT(id) DO UPDATE SET
            environment =
                excluded.environment,
            realm_id_encrypted =
                excluded.realm_id_encrypted,
            access_token_encrypted =
                excluded.access_token_encrypted,
            refresh_token_encrypted =
                excluded.refresh_token_encrypted,
            access_token_expires_at =
                excluded.access_token_expires_at,
            refresh_token_expires_at =
                excluded.refresh_token_expires_at,
            connected_at =
                excluded.connected_at,
            updated_at =
                excluded.updated_at,
            connected_by =
                excluded.connected_by
        """,
        (
            QUICKBOOKS_ENVIRONMENT,
            encrypt_quickbooks_value(
                str(realm_id)
            ),
            encrypt_quickbooks_value(
                access_token
            ),
            encrypt_quickbooks_value(
                refresh_token
            ),
            access_token_expires_at.isoformat(
                timespec="seconds"
            ),
            (
                refresh_token_expires_at.isoformat(
                    timespec="seconds"
                )
                if refresh_token_expires_at
                else None
            ),
            now_datetime.isoformat(
                timespec="seconds"
            ),
            now_datetime.isoformat(
                timespec="seconds"
            ),
            (
                admin_user["id"]
                if admin_user
                else None
            ),
        ),
    )

    connection.commit()
    connection.close()


def get_quickbooks_connection():
    connection = get_db_connection()

    connection_record = connection.execute(
        """
        SELECT *
        FROM quickbooks_connection
        WHERE id = 1
        """
    ).fetchone()

    connection.close()

    if connection_record is None:
        return None

    return {
        "environment": (
            connection_record[
                "environment"
            ]
        ),
        "realm_id": decrypt_quickbooks_value(
            connection_record[
                "realm_id_encrypted"
            ]
        ),
        "access_token": decrypt_quickbooks_value(
            connection_record[
                "access_token_encrypted"
            ]
        ),
        "refresh_token": decrypt_quickbooks_value(
            connection_record[
                "refresh_token_encrypted"
            ]
        ),
        "access_token_expires_at": (
            connection_record[
                "access_token_expires_at"
            ]
        ),
        "refresh_token_expires_at": (
            connection_record[
                "refresh_token_expires_at"
            ]
        ),
        "connected_at": (
            connection_record[
                "connected_at"
            ]
        ),
        "updated_at": (
            connection_record[
                "updated_at"
            ]
        ),
    }

def update_quickbooks_tokens(
    access_token,
    refresh_token,
    access_token_expires_in,
    refresh_token_expires_in=None,
):
    now_datetime = datetime.now(UTC)

    access_token_expires_at = (
        now_datetime
        + timedelta(
            seconds=int(
                access_token_expires_in
            )
        )
    )

    refresh_token_expires_at = None

    if refresh_token_expires_in:
        refresh_token_expires_at = (
            now_datetime
            + timedelta(
                seconds=int(
                    refresh_token_expires_in
                )
            )
        )

    connection = get_db_connection()

    connection.execute(
        """
        UPDATE quickbooks_connection
        SET
            access_token_encrypted = ?,
            refresh_token_encrypted = ?,
            access_token_expires_at = ?,
            refresh_token_expires_at = ?,
            updated_at = ?
        WHERE id = 1
        """,
        (
            encrypt_quickbooks_value(
                access_token
            ),
            encrypt_quickbooks_value(
                refresh_token
            ),
            access_token_expires_at.isoformat(
                timespec="seconds"
            ),
            (
                refresh_token_expires_at.isoformat(
                    timespec="seconds"
                )
                if refresh_token_expires_at
                else None
            ),
            now_datetime.isoformat(
                timespec="seconds"
            ),
        ),
    )

    connection.commit()
    connection.close()


def refresh_quickbooks_access_token(
    connection_data,
):
    discovery_document = (
        get_quickbooks_discovery_document()
    )

    response = requests.post(
        discovery_document[
            "token_endpoint"
        ],
        auth=(
            QUICKBOOKS_CLIENT_ID,
            QUICKBOOKS_CLIENT_SECRET,
        ),
        data={
            "grant_type": "refresh_token",
            "refresh_token": (
                connection_data[
                    "refresh_token"
                ]
            ),
        },
        headers={
            "Accept": "application/json",
            "Content-Type": (
                "application/"
                "x-www-form-urlencoded"
            ),
        },
        timeout=15,
    )

    intuit_tid = response.headers.get(
        "intuit_tid"
    )

    try:
        response.raise_for_status()
        token_data = response.json()

    except (
        requests.RequestException,
        ValueError,
    ) as exc:
        app.logger.error(
            (
                "QuickBooks token refresh failed. "
                "status=%s intuit_tid=%s"
            ),
            response.status_code,
            intuit_tid,
        )

        raise QuickBooksOAuthError(
            (
                "QuickBooks authorization "
                "could not be refreshed."
            )
        ) from exc

    access_token = token_data.get(
        "access_token"
    )

    refresh_token = token_data.get(
        "refresh_token"
    )

    access_expires_in = token_data.get(
        "expires_in"
    )

    refresh_expires_in = token_data.get(
        "x_refresh_token_expires_in"
    )

    if (
        not access_token
        or not refresh_token
        or not access_expires_in
    ):
        raise QuickBooksOAuthError(
            (
                "Intuit did not return all "
                "required refreshed tokens."
            )
        )

    update_quickbooks_tokens(
        access_token=access_token,
        refresh_token=refresh_token,
        access_token_expires_in=(
            access_expires_in
        ),
        refresh_token_expires_in=(
            refresh_expires_in
        ),
    )

    return access_token


def get_valid_quickbooks_access_token():
    connection_data = (
        get_quickbooks_connection()
    )

    if connection_data is None:
        raise QuickBooksOAuthError(
            "QuickBooks is not connected."
        )

    expires_at = datetime.fromisoformat(
        connection_data[
            "access_token_expires_at"
        ]
    )

    refresh_threshold = (
        datetime.now(UTC)
        + timedelta(
            minutes=5
        )
    )

    if expires_at <= refresh_threshold:
        return refresh_quickbooks_access_token(
            connection_data
        )

    return connection_data[
        "access_token"
    ]

def get_quickbooks_customer_by_id(
    quickbooks_customer_id,
):
    connection_data = (
        get_quickbooks_connection()
    )

    if connection_data is None:
        raise QuickBooksOAuthError(
            "QuickBooks is not connected."
        )

    access_token = (
        get_valid_quickbooks_access_token()
    )

    base_url = QUICKBOOKS_API_BASE_URLS[
        QUICKBOOKS_ENVIRONMENT
    ]

    response = requests.get(
        (
            f"{base_url}/v3/company/"
            f"{connection_data['realm_id']}/"
            f"customer/{quickbooks_customer_id}"
        ),
        headers={
            "Authorization": (
                f"Bearer {access_token}"
            ),
            "Accept": "application/json",
        },
        timeout=15,
    )

    intuit_tid = response.headers.get(
        "intuit_tid"
    )

    try:
        response.raise_for_status()
        response_data = response.json()

    except (
        requests.RequestException,
        ValueError,
    ) as exc:
        app.logger.error(
            (
                "QuickBooks customer lookup failed. "
                "customer_id=%s status=%s "
                "intuit_tid=%s"
            ),
            quickbooks_customer_id,
            response.status_code,
            intuit_tid,
        )

        raise QuickBooksOAuthError(
            (
                "The linked QuickBooks customer "
                "could not be retrieved."
            )
        ) from exc

    quickbooks_customer = (
        response_data.get(
            "Customer"
        )
    )

    if not quickbooks_customer:
        raise QuickBooksOAuthError(
            (
                "QuickBooks did not return the "
                "linked customer record."
            )
        )

    return quickbooks_customer


def build_quickbooks_customer_payload(
    customer,
    primary_contact,
):
    contact_first_name = ""

    contact_last_name = ""

    contact_phone = ""

    contact_email = ""

    if primary_contact is not None:
        contact_first_name = (
            primary_contact["first_name"]
            or ""
        ).strip()

        contact_last_name = (
            primary_contact["last_name"]
            or ""
        ).strip()

        contact_phone = (
            primary_contact["phone"]
            or ""
        ).strip()

        contact_email = (
            primary_contact["email"]
            or ""
        ).strip()

    contact_name = (
        f"{contact_first_name} "
        f"{contact_last_name}"
    ).strip()

    display_name = (
        (customer["display_name"] or "").strip()
        or (
            customer["commercial_name"]
            or ""
        ).strip()
        or contact_name
        or f"Testa Customer {customer['id']}"
    )

    payload = {
        "DisplayName": display_name,
        "Active": (
            customer["status"]
            == "active"
        ),
    }

    if (
        customer["customer_type"]
        == "commercial"
    ):
        company_name = (
            (
                customer["commercial_name"]
                or ""
            ).strip()
            or display_name
        )

        payload[
            "CompanyName"
        ] = company_name

    if contact_first_name:
        payload[
            "GivenName"
        ] = contact_first_name

    if contact_last_name:
        payload[
            "FamilyName"
        ] = contact_last_name

    if contact_phone:
        payload[
            "PrimaryPhone"
        ] = {
            "FreeFormNumber": (
                contact_phone
            )
        }

    if contact_email:
        payload[
            "PrimaryEmailAddr"
        ] = {
            "Address": (
                contact_email
            )
        }

    address = {}

    if customer["address_line_1"]:
        address[
            "Line1"
        ] = customer[
            "address_line_1"
        ]

    if customer["address_line_2"]:
        address[
            "Line2"
        ] = customer[
            "address_line_2"
        ]

    if customer["city"]:
        address[
            "City"
        ] = customer[
            "city"
        ]

    if customer["state"]:
        address[
            "CountrySubDivisionCode"
        ] = customer[
            "state"
        ]

    if customer["postal_code"]:
        address[
            "PostalCode"
        ] = customer[
            "postal_code"
        ]

    if address:
        payload[
            "BillAddr"
        ] = address

    return payload


def sync_customer_to_quickbooks(
    customer_id,
):
    connection_data = (
        get_quickbooks_connection()
    )

    if connection_data is None:
        raise QuickBooksOAuthError(
            "QuickBooks is not connected."
        )

    connection = get_db_connection()

    customer = connection.execute(
        """
        SELECT *
        FROM customers
        WHERE id = ?
        """,
        (customer_id,),
    ).fetchone()

    if customer is None:
        connection.close()

        raise RuntimeError(
            "The customer could not be found."
        )

    primary_contact = connection.execute(
        """
        SELECT *
        FROM customer_contacts
        WHERE customer_id = ?
          AND is_primary = 1
          AND is_active = 1
        LIMIT 1
        """,
        (customer_id,),
    ).fetchone()

    connection.close()

    payload = (
        build_quickbooks_customer_payload(
            customer,
            primary_contact,
        )
    )

    quickbooks_customer_id = (
        customer[
            "quickbooks_customer_id"
        ]
    )

    is_existing_quickbooks_customer = bool(
        quickbooks_customer_id
    )

    if is_existing_quickbooks_customer:
        if (
            customer[
                "quickbooks_environment"
            ]
            and customer[
                "quickbooks_environment"
            ] != QUICKBOOKS_ENVIRONMENT
        ):
            raise QuickBooksOAuthError(
                (
                    "This customer is linked to a "
                    "different QuickBooks environment."
                )
            )

        if (
            customer[
                "quickbooks_realm_id"
            ]
            and customer[
                "quickbooks_realm_id"
            ] != connection_data[
                "realm_id"
            ]
        ):
            raise QuickBooksOAuthError(
                (
                    "This customer is linked to a "
                    "different QuickBooks company."
                )
            )

        current_quickbooks_customer = (
            get_quickbooks_customer_by_id(
                quickbooks_customer_id
            )
        )

        sync_token = (
            current_quickbooks_customer.get(
                "SyncToken"
            )
        )

        if sync_token is None:
            raise QuickBooksOAuthError(
                (
                    "QuickBooks did not provide a "
                    "SyncToken for this customer."
                )
            )

        payload[
            "Id"
        ] = str(
            quickbooks_customer_id
        )

        payload[
            "SyncToken"
        ] = str(
            sync_token
        )

        payload[
            "sparse"
        ] = True

    access_token = (
        get_valid_quickbooks_access_token()
    )

    base_url = QUICKBOOKS_API_BASE_URLS[
        QUICKBOOKS_ENVIRONMENT
    ]

    response = requests.post(
        (
            f"{base_url}/v3/company/"
            f"{connection_data['realm_id']}/"
            "customer"
        ),
        json=payload,
        headers={
            "Authorization": (
                f"Bearer {access_token}"
            ),
            "Accept": "application/json",
            "Content-Type": (
                "application/json"
            ),
        },
        timeout=15,
    )

    intuit_tid = response.headers.get(
        "intuit_tid"
    )

    try:
        response.raise_for_status()

        response_data = (
            response.json()
        )

    except (
        requests.RequestException,
        ValueError,
    ) as exc:
        app.logger.error(
            (
                "QuickBooks customer sync failed. "
                "customer_id=%s status=%s "
                "intuit_tid=%s response=%s"
            ),
            customer_id,
            response.status_code,
            intuit_tid,
            response.text[:2000],
        )

        raise QuickBooksOAuthError(
            (
                "QuickBooks could not save "
                "this customer."
            )
        ) from exc

    quickbooks_customer = (
        response_data.get(
            "Customer"
        )
    )

    if not quickbooks_customer:
        raise QuickBooksOAuthError(
            (
                "QuickBooks did not return the "
                "saved customer record."
            )
        )

    returned_customer_id = str(
        quickbooks_customer.get(
            "Id",
            "",
        )
    ).strip()

    returned_sync_token = str(
        quickbooks_customer.get(
            "SyncToken",
            "",
        )
    ).strip()

    if not returned_customer_id:
        raise QuickBooksOAuthError(
            (
                "QuickBooks did not return a "
                "Customer ID."
            )
        )

    now = current_timestamp()

    connection = get_db_connection()

    connection.execute(
        """
        UPDATE customers
        SET
            display_name = COALESCE(
                NULLIF(
                    display_name,
                    ''
                ),
                ?
            ),
            quickbooks_environment = ?,
            quickbooks_realm_id = ?,
            quickbooks_customer_id = ?,
            quickbooks_fully_qualified_name = ?,
            quickbooks_sync_token = ?,
            quickbooks_last_synced_at = ?,
            updated_at = ?
        WHERE id = ?
        """,
        (
            quickbooks_customer.get(
                "DisplayName"
            ),
            QUICKBOOKS_ENVIRONMENT,
            connection_data[
                "realm_id"
            ],
            returned_customer_id,
            quickbooks_customer.get(
                "FullyQualifiedName"
            ),
            returned_sync_token or None,
            now,
            now,
            customer_id,
        ),
    )

    connection.commit()
    connection.close()

    return {
        "created": (
            not is_existing_quickbooks_customer
        ),
        "quickbooks_customer": (
            quickbooks_customer
        ),
    }

def automatically_sync_customer_to_quickbooks(
    customer_id,
):
    try:
        connection_data = (
            get_quickbooks_connection()
        )

    except (
        QuickBooksConfigurationError,
        QuickBooksOAuthError,
    ):
        app.logger.exception(
            (
                "QuickBooks connection could not "
                "be checked before automatic "
                "customer synchronization."
            )
        )

        return {
            "attempted": False,
            "succeeded": False,
        }

    if connection_data is None:
        return {
            "attempted": False,
            "succeeded": False,
        }

    try:
        result = (
            sync_customer_to_quickbooks(
                customer_id
            )
        )

    except (
        QuickBooksConfigurationError,
        QuickBooksOAuthError,
        RuntimeError,
    ):
        app.logger.exception(
            (
                "Automatic QuickBooks customer "
                "synchronization failed for "
                "customer %s."
            ),
            customer_id,
        )

        return {
            "attempted": True,
            "succeeded": False,
        }

    return {
        "attempted": True,
        "succeeded": True,
        "created": result["created"],
    }

def query_quickbooks_customers(
    start_position=1,
    max_results=25,
):
    connection_data = (
        get_quickbooks_connection()
    )

    if connection_data is None:
        raise QuickBooksOAuthError(
            "QuickBooks is not connected."
        )

    access_token = (
        get_valid_quickbooks_access_token()
    )

    base_url = QUICKBOOKS_API_BASE_URLS[
        QUICKBOOKS_ENVIRONMENT
    ]

    query = (
        "SELECT * FROM Customer "
        f"STARTPOSITION {int(start_position)} "
        f"MAXRESULTS {int(max_results)}"
    )

    response = requests.get(
        (
            f"{base_url}/v3/company/"
            f"{connection_data['realm_id']}/query"
        ),
        params={
            "query": query,
        },
        headers={
            "Authorization": (
                f"Bearer {access_token}"
            ),
            "Accept": "application/json",
        },
        timeout=15,
    )

    intuit_tid = response.headers.get(
        "intuit_tid"
    )

    try:
        response.raise_for_status()
        response_data = response.json()

    except (
        requests.RequestException,
        ValueError,
    ) as exc:
        app.logger.error(
            (
                "QuickBooks customer query failed. "
                "status=%s intuit_tid=%s"
            ),
            response.status_code,
            intuit_tid,
        )

        raise QuickBooksOAuthError(
            (
                "QuickBooks customer data "
                "could not be retrieved."
            )
        ) from exc

    customers = (
        response_data
        .get(
            "QueryResponse",
            {},
        )
        .get(
            "Customer",
            [],
        )
    )

    customers.sort(
        key=lambda customer: (
            customer.get(
                "DisplayName",
                "",
            ).casefold()
        )
    )

    return customers

def iter_quickbooks_customer_batches(
    batch_size=100,
):
    start_position = 1

    while True:
        customer_batch = (
            query_quickbooks_customers(
                start_position=start_position,
                max_results=batch_size,
            )
        )

        if not customer_batch:
            break

        yield customer_batch

        if len(customer_batch) < batch_size:
            break

        start_position += batch_size

def map_quickbooks_customer_for_testa(
    quickbooks_customer,
):
    company_name = (
        quickbooks_customer
        .get(
            "CompanyName",
            "",
        )
        .strip()
    )

    display_name = (
        quickbooks_customer
        .get(
            "DisplayName",
            "",
        )
        .strip()
    )

    first_name = (
        quickbooks_customer
        .get(
            "GivenName",
            "",
        )
        .strip()
    )

    last_name = (
        quickbooks_customer
        .get(
            "FamilyName",
            "",
        )
        .strip()
    )

    billing_address = (
        quickbooks_customer.get(
            "BillAddr"
        )
        or {}
    )

    phone_data = (
        quickbooks_customer.get(
            "PrimaryPhone"
        )
        or {}
    )

    email_data = (
        quickbooks_customer.get(
            "PrimaryEmailAddr"
        )
        or {}
    )

    parent_reference = (
        quickbooks_customer.get(
            "ParentRef"
        )
        or {}
    )

    if company_name:
        proposed_customer_type = (
            "commercial"
        )

    elif first_name or last_name:
        proposed_customer_type = (
            "residential"
        )

    else:
        proposed_customer_type = (
            "needs_review"
        )

    missing_fields = []

    if not billing_address.get("Line1"):
        missing_fields.append(
            "address"
        )

    if not billing_address.get("City"):
        missing_fields.append(
            "city"
        )

    if not billing_address.get(
        "CountrySubDivisionCode"
    ):
        missing_fields.append(
            "state"
        )

    if not billing_address.get(
        "PostalCode"
    ):
        missing_fields.append(
            "ZIP"
        )

    if not first_name:
        missing_fields.append(
            "contact first name"
        )

    if not last_name:
        missing_fields.append(
            "contact last name"
        )

    if not phone_data.get(
        "FreeFormNumber"
    ):
        missing_fields.append(
            "phone"
        )

    if not email_data.get(
        "Address"
    ):
        missing_fields.append(
            "email"
        )

    if (
        proposed_customer_type
        == "needs_review"
    ):
        missing_fields.append(
            "customer type"
        )

    return {
        "quickbooks_customer_id": (
            str(
                quickbooks_customer.get(
                    "Id",
                    "",
                )
            )
        ),
        "display_name": display_name,
        "company_name": company_name,
        "proposed_customer_type": (
            proposed_customer_type
        ),
        "first_name": first_name,
        "last_name": last_name,
        "phone": phone_data.get(
            "FreeFormNumber",
            "",
        ),
        "email": email_data.get(
            "Address",
            "",
        ),
        "address_line_1": (
            billing_address.get(
                "Line1",
                "",
            )
        ),
        "address_line_2": (
            billing_address.get(
                "Line2",
                "",
            )
        ),
        "city": billing_address.get(
            "City",
            "",
        ),
        "state": billing_address.get(
            "CountrySubDivisionCode",
            "",
        ),
        "postal_code": (
            billing_address.get(
                "PostalCode",
                "",
            )
        ),
        "quickbooks_parent_customer_id": (
            str(
                parent_reference.get(
                    "value",
                    "",
                )
            )
            if parent_reference
            else ""
        ),
        "quickbooks_parent_name": (
            parent_reference.get(
                "name",
                "",
            )
            if parent_reference
            else ""
        ),
        "quickbooks_fully_qualified_name": (
            quickbooks_customer.get(
                "FullyQualifiedName",
                "",
            )
        ),
        "quickbooks_sync_token": (
            quickbooks_customer.get(
                "SyncToken",
                "",
            )
        ),
        "is_active": (
            bool(
                quickbooks_customer.get(
                    "Active",
                    True,
                )
            )
        ),
        "missing_fields": (
            missing_fields
        ),
        "needs_review": (
            len(missing_fields) > 0
        ),
        "ready_without_review": (
            len(missing_fields) == 0
        ),
    }

def process_quickbooks_customer_import_batch(
    job_id,
):
    job = get_quickbooks_customer_import_job(
        job_id
    )

    if job is None:
        raise RuntimeError(
            "QuickBooks customer import job "
            "could not be found."
        )

    if job["status"] == "completed":
        return {
            "job_id": job_id,
            "batch_count": 0,
            "imported": 0,
            "updated": 0,
            "needs_review": 0,
            "completed": True,
        }

    if job["status"] == "failed":
        raise RuntimeError(
            "QuickBooks customer import job "
            "must be resumed before continuing."
        )

    connection_data = (
        get_quickbooks_connection()
    )

    if connection_data is None:
        raise QuickBooksOAuthError(
            "QuickBooks is not connected."
        )

    if (
        job["environment"]
        != QUICKBOOKS_ENVIRONMENT
        or job["quickbooks_realm_id"]
        != connection_data["realm_id"]
    ):
        raise RuntimeError(
            "QuickBooks customer import job "
            "does not match the connected "
            "QuickBooks company."
        )

    mark_quickbooks_customer_import_job_running(
        job_id
    )

    start_position = job[
        "next_start_position"
    ]

    batch_size = job[
        "batch_size"
    ]

    try:
        quickbooks_customers = (
            query_quickbooks_customers(
                start_position=start_position,
                max_results=batch_size,
            )
        )

    except Exception as exc:
        fail_quickbooks_customer_import_job(
            job_id,
            str(exc),
        )
        raise

    if not quickbooks_customers:
        complete_quickbooks_customer_import_job(
            job_id
        )

        return {
            "job_id": job_id,
            "batch_count": 0,
            "imported": 0,
            "updated": 0,
            "needs_review": 0,
            "completed": True,
        }

    now = current_timestamp()

    connection = get_db_connection()
    cursor = connection.cursor()

    imported_count = 0
    updated_count = 0
    review_count = 0

    try:
        for quickbooks_customer in (
            quickbooks_customers
        ):
            mapped = (
                map_quickbooks_customer_for_testa(
                    quickbooks_customer
                )
            )

            quickbooks_customer_id = mapped[
                "quickbooks_customer_id"
            ]

            existing_customer = cursor.execute(
                """
                SELECT id
                FROM customers
                WHERE quickbooks_environment = ?
                  AND quickbooks_realm_id = ?
                  AND quickbooks_customer_id = ?
                """,
                (
                    QUICKBOOKS_ENVIRONMENT,
                    connection_data[
                        "realm_id"
                    ],
                    quickbooks_customer_id,
                ),
            ).fetchone()

            customer_type = mapped[
                "proposed_customer_type"
            ]

            if customer_type not in {
                "residential",
                "commercial",
            }:
                customer_type = None

            commercial_name = None

            if customer_type == "commercial":
                commercial_name = (
                    mapped["company_name"]
                    or mapped["display_name"]
                    or None
                )

            display_name = (
                mapped["display_name"]
                or mapped["company_name"]
                or (
                    (
                        f"{mapped['first_name']} "
                        f"{mapped['last_name']}"
                    ).strip()
                )
                or None
            )

            review_notes = None

            if mapped["missing_fields"]:
                review_notes = (
                    "Profile may need updating. "
                    "Missing: "
                    + ", ".join(
                        mapped["missing_fields"]
                    )
                    + "."
                )

            status = (
                "active"
                if mapped["is_active"]
                else "inactive"
            )

            if existing_customer:
                customer_id = (
                    existing_customer["id"]
                )

                cursor.execute(
                    """
                    UPDATE customers
                    SET
                        customer_type = ?,
                        commercial_name = ?,
                        display_name = ?,
                        address_line_1 = ?,
                        address_line_2 = ?,
                        city = ?,
                        state = ?,
                        postal_code = ?,
                        quickbooks_environment = ?,
                        quickbooks_realm_id = ?,
                        quickbooks_parent_customer_id = ?,
                        quickbooks_fully_qualified_name = ?,
                        quickbooks_sync_token = ?,
                        quickbooks_last_synced_at = ?,
                        needs_review = ?,
                        review_notes = ?,
                        status = ?,
                        updated_at = ?
                    WHERE id = ?
                    """,
                    (
                        customer_type,
                        commercial_name,
                        display_name,
                        mapped[
                            "address_line_1"
                        ] or None,
                        mapped[
                            "address_line_2"
                        ] or None,
                        mapped["city"] or None,
                        mapped["state"] or None,
                        mapped[
                            "postal_code"
                        ] or None,
                        QUICKBOOKS_ENVIRONMENT,
                        connection_data[
                            "realm_id"
                        ],
                        mapped[
                            "quickbooks_parent_customer_id"
                        ] or None,
                        mapped[
                            "quickbooks_fully_qualified_name"
                        ] or None,
                        mapped[
                            "quickbooks_sync_token"
                        ] or None,
                        now,
                        (
                            1
                            if mapped["needs_review"]
                            else 0
                        ),
                        review_notes,
                        status,
                        now,
                        customer_id,
                    ),
                )

                updated_count += 1

            else:
                cursor.execute(
                    """
                    INSERT INTO customers (
                        customer_type,
                        commercial_name,
                        display_name,
                        is_general_contractor,
                        address_line_1,
                        address_line_2,
                        city,
                        state,
                        postal_code,
                        default_salesperson_id,
                        uses_third_party_billing,
                        default_billing_customer_id,
                        quickbooks_environment,
                        quickbooks_realm_id,
                        quickbooks_customer_id,
                        quickbooks_parent_customer_id,
                        quickbooks_fully_qualified_name,
                        quickbooks_sync_token,
                        quickbooks_last_synced_at,
                        parent_customer_id,
                        needs_review,
                        review_notes,
                        status,
                        notes,
                        created_at,
                        updated_at
                    )
                    VALUES (
                        ?, ?, ?, 0,
                        ?, ?, ?, ?, ?,
                        NULL,
                        0,
                        NULL,
                        ?, ?, ?, ?, ?, ?, ?,
                        NULL,
                        ?, ?,
                        ?,
                        NULL,
                        ?, ?
                    )
                    """,
                    (
                        customer_type,
                        commercial_name,
                        display_name,
                        mapped[
                            "address_line_1"
                        ] or None,
                        mapped[
                            "address_line_2"
                        ] or None,
                        mapped["city"] or None,
                        mapped["state"] or None,
                        mapped[
                            "postal_code"
                        ] or None,
                        QUICKBOOKS_ENVIRONMENT,
                        connection_data[
                            "realm_id"
                        ],
                        quickbooks_customer_id,
                        mapped[
                            "quickbooks_parent_customer_id"
                        ] or None,
                        mapped[
                            "quickbooks_fully_qualified_name"
                        ] or None,
                        mapped[
                            "quickbooks_sync_token"
                        ] or None,
                        now,
                        (
                            1
                            if mapped["needs_review"]
                            else 0
                        ),
                        review_notes,
                        status,
                        now,
                        now,
                    ),
                )

                customer_id = (
                    cursor.lastrowid
                )

                imported_count += 1

            if mapped["needs_review"]:
                review_count += 1

            has_contact_data = any(
                [
                    mapped["first_name"],
                    mapped["last_name"],
                    mapped["phone"],
                    mapped["email"],
                ]
            )

            if has_contact_data:
                existing_contact = (
                    cursor.execute(
                        """
                        SELECT *
                        FROM customer_contacts
                        WHERE customer_id = ?
                          AND is_primary = 1
                        LIMIT 1
                        """,
                        (customer_id,),
                    ).fetchone()
                )

                if existing_contact:
                    cursor.execute(
                        """
                        UPDATE customer_contacts
                        SET
                            first_name = ?,
                            last_name = ?,
                            phone = ?,
                            email = ?,
                            updated_at = ?
                        WHERE id = ?
                        """,
                        (
                            (
                                mapped["first_name"]
                                or existing_contact[
                                    "first_name"
                                ]
                            ),
                            (
                                mapped["last_name"]
                                or existing_contact[
                                    "last_name"
                                ]
                            ),
                            (
                                mapped["phone"]
                                or existing_contact[
                                    "phone"
                                ]
                            ),
                            (
                                mapped["email"]
                                or existing_contact[
                                    "email"
                                ]
                            ),
                            now,
                            existing_contact["id"],
                        ),
                    )

                else:
                    cursor.execute(
                        """
                        INSERT INTO customer_contacts (
                            customer_id,
                            first_name,
                            last_name,
                            job_title,
                            phone,
                            phone_type,
                            email,
                            is_primary,
                            is_billing_contact,
                            is_active,
                            notes,
                            created_at,
                            updated_at
                        )
                        VALUES (
                            ?, ?, ?, NULL,
                            ?, NULL, ?,
                            1, 0, 1,
                            NULL, ?, ?
                        )
                        """,
                        (
                            customer_id,
                            mapped[
                                "first_name"
                            ] or None,
                            mapped[
                                "last_name"
                            ] or None,
                            mapped[
                                "phone"
                            ] or None,
                            mapped[
                                "email"
                            ] or None,
                            now,
                            now,
                        ),
                    )

        batch_count = len(
            quickbooks_customers
        )

        next_start_position = (
            start_position
            + batch_count
        )

        import_is_complete = (
            batch_count < batch_size
        )

        connection.commit()
        connection.close()

        update_quickbooks_customer_import_job_progress(
            job_id=job_id,
            batch_count=batch_count,
            imported_count=imported_count,
            updated_count=updated_count,
            needs_review_count=review_count,
            next_start_position=(
                next_start_position
            ),
        )

        if import_is_complete:
            complete_quickbooks_customer_import_job(
                job_id
            )

    except Exception as exc:
        connection.rollback()
        connection.close()

        fail_quickbooks_customer_import_job(
            job_id,
            str(exc),
        )

        raise

    return {
        "job_id": job_id,
        "batch_count": batch_count,
        "imported": imported_count,
        "updated": updated_count,
        "needs_review": review_count,
        "completed": import_is_complete,
    }

def get_quickbooks_customer_import_job(
    job_id,
):
    connection = get_db_connection()

    job = connection.execute(
        """
        SELECT *
        FROM quickbooks_customer_import_jobs
        WHERE id = ?
        """,
        (job_id,),
    ).fetchone()

    connection.close()

    return job


def get_latest_quickbooks_customer_import_job():
    connection = get_db_connection()

    job = connection.execute(
        """
        SELECT *
        FROM quickbooks_customer_import_jobs
        ORDER BY id DESC
        LIMIT 1
        """
    ).fetchone()

    connection.close()

    return job

def get_latest_connected_quickbooks_customer_import_job():
    connection_data = (
        get_quickbooks_connection()
    )

    if connection_data is None:
        return None

    connection = get_db_connection()

    job = connection.execute(
        """
        SELECT *
        FROM quickbooks_customer_import_jobs
        WHERE environment = ?
          AND quickbooks_realm_id = ?
        ORDER BY id DESC
        LIMIT 1
        """,
        (
            QUICKBOOKS_ENVIRONMENT,
            connection_data["realm_id"],
        ),
    ).fetchone()

    connection.close()

    return job

def get_active_quickbooks_customer_import_job():
    connection_data = (
        get_quickbooks_connection()
    )

    if connection_data is None:
        return None

    connection = get_db_connection()

    job = connection.execute(
        """
        SELECT *
        FROM quickbooks_customer_import_jobs
        WHERE environment = ?
          AND quickbooks_realm_id = ?
          AND status IN (
              'pending',
              'running'
          )
        ORDER BY id DESC
        LIMIT 1
        """,
        (
            QUICKBOOKS_ENVIRONMENT,
            connection_data["realm_id"],
        ),
    ).fetchone()

    connection.close()

    return job


def create_quickbooks_customer_import_job():
    connection_data = (
        get_quickbooks_connection()
    )

    if connection_data is None:
        raise QuickBooksOAuthError(
            "QuickBooks is not connected."
        )

    existing_job = (
        get_active_quickbooks_customer_import_job()
    )

    if existing_job is not None:
        return existing_job["id"]

    admin_user = get_current_admin_user()

    now = current_timestamp()

    connection = get_db_connection()

    cursor = connection.execute(
        """
        INSERT INTO quickbooks_customer_import_jobs (
            environment,
            quickbooks_realm_id,
            status,
            next_start_position,
            batch_size,
            processed_count,
            imported_count,
            updated_count,
            needs_review_count,
            total_customer_count,
            last_batch_count,
            error_message,
            started_at,
            completed_at,
            failed_at,
            created_at,
            updated_at,
            started_by
        )
        VALUES (
            ?, ?,
            'pending',
            1,
            ?,
            0,
            0,
            0,
            0,
            NULL,
            0,
            NULL,
            NULL,
            NULL,
            NULL,
            ?,
            ?,
            ?
        )
        """,
        (
            QUICKBOOKS_ENVIRONMENT,
            connection_data["realm_id"],
            QUICKBOOKS_CUSTOMER_IMPORT_BATCH_SIZE,
            now,
            now,
            (
                admin_user["id"]
                if admin_user
                else None
            ),
        ),
    )

    job_id = cursor.lastrowid

    connection.commit()
    connection.close()

    return job_id


def mark_quickbooks_customer_import_job_running(
    job_id,
):
    now = current_timestamp()

    connection = get_db_connection()

    connection.execute(
        """
        UPDATE quickbooks_customer_import_jobs
        SET
            status = 'running',
            started_at = COALESCE(
                started_at,
                ?
            ),
            failed_at = NULL,
            error_message = NULL,
            updated_at = ?
        WHERE id = ?
        """,
        (
            now,
            now,
            job_id,
        ),
    )

    connection.commit()
    connection.close()


def update_quickbooks_customer_import_job_progress(
    job_id,
    batch_count,
    imported_count,
    updated_count,
    needs_review_count,
    next_start_position,
    total_customer_count=None,
):
    now = current_timestamp()

    connection = get_db_connection()

    connection.execute(
        """
        UPDATE quickbooks_customer_import_jobs
        SET
            status = 'running',
            next_start_position = ?,
            processed_count =
                processed_count + ?,
            imported_count =
                imported_count + ?,
            updated_count =
                updated_count + ?,
            needs_review_count =
                needs_review_count + ?,
            total_customer_count =
                COALESCE(
                    ?,
                    total_customer_count
                ),
            last_batch_count = ?,
            error_message = NULL,
            failed_at = NULL,
            updated_at = ?
        WHERE id = ?
        """,
        (
            next_start_position,
            batch_count,
            imported_count,
            updated_count,
            needs_review_count,
            total_customer_count,
            batch_count,
            now,
            job_id,
        ),
    )

    connection.commit()
    connection.close()


def complete_quickbooks_customer_import_job(
    job_id,
):
    now = current_timestamp()

    connection = get_db_connection()

    connection.execute(
        """
        UPDATE quickbooks_customer_import_jobs
        SET
            status = 'completed',
            total_customer_count =
                processed_count,
            completed_at = ?,
            failed_at = NULL,
            error_message = NULL,
            updated_at = ?
        WHERE id = ?
        """,
        (
            now,
            now,
            job_id,
        ),
    )

    connection.commit()
    connection.close()

def fail_quickbooks_customer_import_job(
    job_id,
    error_message,
):
    now = current_timestamp()

    safe_error_message = (
        str(error_message or "")
        .strip()[:1000]
    )

    connection = get_db_connection()

    connection.execute(
        """
        UPDATE quickbooks_customer_import_jobs
        SET
            status = 'failed',
            failed_at = ?,
            error_message = ?,
            updated_at = ?
        WHERE id = ?
        """,
        (
            now,
            safe_error_message or None,
            now,
            job_id,
        ),
    )

    connection.commit()
    connection.close()


def resume_quickbooks_customer_import_job(
    job_id,
):
    now = current_timestamp()

    connection = get_db_connection()

    connection.execute(
        """
        UPDATE quickbooks_customer_import_jobs
        SET
            status = 'pending',
            failed_at = NULL,
            error_message = NULL,
            updated_at = ?
        WHERE id = ?
          AND status = 'failed'
        """,
        (
            now,
            job_id,
        ),
    )

    connection.commit()
    connection.close()

# =========================================================
# DATABASE HELPERS
# =========================================================

def get_db_connection():
    connection = sqlite3.connect(DATABASE_PATH)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    return connection


def ensure_database_schema():
    connection = get_db_connection()
    cursor = connection.cursor()

    # Create admin_users first because several other tables reference it.
    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS admin_users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            first_name TEXT NOT NULL,
            last_name TEXT NOT NULL,
            email TEXT NOT NULL UNIQUE COLLATE NOCASE,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'editor',
            is_active INTEGER NOT NULL DEFAULT 1,
            account_status TEXT NOT NULL DEFAULT 'active',
            session_version INTEGER NOT NULL DEFAULT 1,
            email_verified INTEGER NOT NULL DEFAULT 1,
            last_login TEXT,
            frozen_at TEXT,
            frozen_reason TEXT,
            frozen_by INTEGER,
            disabled_at TEXT,
            disabled_reason TEXT,
            disabled_by INTEGER,
            mfa_enabled INTEGER NOT NULL DEFAULT 0,
            mfa_secret TEXT,
            mfa_enrolled_at TEXT,
            mfa_reset_required INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            created_by INTEGER,
            FOREIGN KEY (created_by)
                REFERENCES admin_users (id)
                ON DELETE SET NULL,
            FOREIGN KEY (frozen_by)
                REFERENCES admin_users (id)
                ON DELETE SET NULL,
            FOREIGN KEY (disabled_by)
                REFERENCES admin_users (id)
                ON DELETE SET NULL,
            CHECK (
                role IN (
                    'owner',
                    'administrator',
                    'editor'
                )
            ),
            CHECK (
                account_status IN (
                    'active',
                    'frozen',
                    'disabled'
                )
            )
        )
        """
    )

    admin_user_columns = {
        row["name"]
        for row in cursor.execute(
            "PRAGMA table_info(admin_users)"
        ).fetchall()
    }

    if "account_status" not in admin_user_columns:
        cursor.execute(
            """
            ALTER TABLE admin_users
            ADD COLUMN account_status TEXT
            NOT NULL DEFAULT 'active'
            """
        )

    if "session_version" not in admin_user_columns:
        cursor.execute(
            """
            ALTER TABLE admin_users
            ADD COLUMN session_version INTEGER
            NOT NULL DEFAULT 1
            """
        )

    if "frozen_at" not in admin_user_columns:
        cursor.execute(
            """
            ALTER TABLE admin_users
            ADD COLUMN frozen_at TEXT
            """
        )

    if "frozen_reason" not in admin_user_columns:
        cursor.execute(
            """
            ALTER TABLE admin_users
            ADD COLUMN frozen_reason TEXT
            """
        )

    if "frozen_by" not in admin_user_columns:
        cursor.execute(
            """
            ALTER TABLE admin_users
            ADD COLUMN frozen_by INTEGER
            """
        )

    if "disabled_at" not in admin_user_columns:
        cursor.execute(
            """
            ALTER TABLE admin_users
            ADD COLUMN disabled_at TEXT
            """
        )

    if "disabled_reason" not in admin_user_columns:
        cursor.execute(
            """
            ALTER TABLE admin_users
            ADD COLUMN disabled_reason TEXT
            """
        )

    if "disabled_by" not in admin_user_columns:
        cursor.execute(
            """
            ALTER TABLE admin_users
            ADD COLUMN disabled_by INTEGER
            """
        )

    if "mfa_enabled" not in admin_user_columns:
        cursor.execute(
            """
            ALTER TABLE admin_users
            ADD COLUMN mfa_enabled INTEGER
            NOT NULL DEFAULT 0
            """
        )

    if "mfa_secret" not in admin_user_columns:
        cursor.execute(
            """
            ALTER TABLE admin_users
            ADD COLUMN mfa_secret TEXT
            """
        )

    if "mfa_enrolled_at" not in admin_user_columns:
        cursor.execute(
            """
            ALTER TABLE admin_users
            ADD COLUMN mfa_enrolled_at TEXT
            """
        )

    if "mfa_reset_required" not in admin_user_columns:
        cursor.execute(
            """
            ALTER TABLE admin_users
            ADD COLUMN mfa_reset_required INTEGER
            NOT NULL DEFAULT 0
            """
        )

    # Preserve compatibility with the existing is_active field.
    cursor.execute(
        """
        UPDATE admin_users
        SET account_status = 'disabled'
        WHERE is_active = 0
          AND account_status = 'active'
        """
    )

    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS admin_invitations (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            first_name TEXT NOT NULL,
            last_name TEXT NOT NULL,
            email TEXT NOT NULL COLLATE NOCASE,
            role TEXT NOT NULL,
            token_hash TEXT NOT NULL UNIQUE,
            invited_by INTEGER NOT NULL,
            created_at TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            used_at TEXT,
            cancelled_at TEXT,
            cancelled_by INTEGER,
            FOREIGN KEY (invited_by)
                REFERENCES admin_users (id)
                ON DELETE CASCADE,
            FOREIGN KEY (cancelled_by)
                REFERENCES admin_users (id)
                ON DELETE SET NULL,
            CHECK (
                role IN (
                    'owner',
                    'administrator',
                    'editor'
                )
            )
        )
        """
    )

    cursor.execute(
        """
        CREATE INDEX IF NOT EXISTS idx_admin_invitations_email
        ON admin_invitations (
            email,
            created_at
        )
        """
    )

    cursor.execute(
        """
        CREATE INDEX IF NOT EXISTS idx_admin_invitations_status
        ON admin_invitations (
            used_at,
            cancelled_at,
            expires_at
        )
        """
    )

    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS admin_mfa_recovery_codes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            admin_user_id INTEGER NOT NULL,
            code_hash TEXT NOT NULL,
            created_at TEXT NOT NULL,
            used_at TEXT,
            FOREIGN KEY (admin_user_id)
                REFERENCES admin_users (id)
                ON DELETE CASCADE
        )
        """
    )

    cursor.execute(
        """
        CREATE INDEX IF NOT EXISTS idx_admin_mfa_recovery_codes_user
        ON admin_mfa_recovery_codes (
            admin_user_id,
            used_at
        )
        """
    )

    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS admin_password_reset_requests (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            normalized_email TEXT NOT NULL,
            ip_address TEXT,
            requested_at TEXT NOT NULL
        )
        """
    )

    cursor.execute(
        """
        CREATE INDEX IF NOT EXISTS idx_admin_password_reset_requests_email
        ON admin_password_reset_requests (
            normalized_email,
            requested_at
        )
        """
    )

    cursor.execute(
        """
        CREATE INDEX IF NOT EXISTS idx_admin_password_reset_requests_ip
        ON admin_password_reset_requests (
            ip_address,
            requested_at
        )
        """
    )

    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS admin_password_reset_tokens (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            admin_user_id INTEGER NOT NULL,
            token_hash TEXT NOT NULL UNIQUE,
            created_at TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            used_at TEXT,
            invalidated_at TEXT,
            FOREIGN KEY (admin_user_id)
                REFERENCES admin_users (id)
                ON DELETE CASCADE
        )
        """
    )

    cursor.execute(
        """
        CREATE INDEX IF NOT EXISTS idx_admin_password_reset_tokens_user
        ON admin_password_reset_tokens (
            admin_user_id,
            created_at
        )
        """
    )

    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS projects (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            title TEXT NOT NULL,
            slug TEXT NOT NULL UNIQUE,
            project_type TEXT,
            location_city TEXT,
            location_state TEXT,
            roofing_system TEXT,
            manufacturer TEXT,
            panel_profile TEXT,
            color TEXT,
            scope TEXT,
            completion_date TEXT,
            short_description TEXT,
            full_description TEXT,
            status TEXT NOT NULL DEFAULT 'draft',
            is_featured INTEGER NOT NULL DEFAULT 0,
            display_order INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            published_at TEXT
        )
        """
    )

    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS project_images (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            project_id INTEGER NOT NULL,
            filename TEXT NOT NULL,
            alt_text TEXT,
            caption TEXT,
            display_order INTEGER NOT NULL DEFAULT 0,
            is_cover INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL,
            FOREIGN KEY (project_id)
                REFERENCES projects (id)
                ON DELETE CASCADE
        )
        """
    )

    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS homepage_settings (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            hero_caption TEXT,
            updated_at TEXT NOT NULL,
            updated_by INTEGER,
            FOREIGN KEY (updated_by)
                REFERENCES admin_users (id)
                ON DELETE SET NULL
        )
        """
    )

    cursor.execute(
        """
        INSERT OR IGNORE INTO homepage_settings (
            id,
            hero_caption,
            updated_at
        )
        VALUES (1, '', ?)
        """,
        (datetime.now(UTC).isoformat(timespec="seconds"),),
    )

    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS homepage_hero_slides (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            filename TEXT NOT NULL,
            alt_text TEXT,
            caption TEXT,
            project_title TEXT,
            location TEXT,
            display_order INTEGER NOT NULL DEFAULT 0,
            is_active INTEGER NOT NULL DEFAULT 1,
            is_builtin INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            created_by INTEGER,
            updated_by INTEGER,
            FOREIGN KEY (created_by)
                REFERENCES admin_users (id)
                ON DELETE SET NULL,
            FOREIGN KEY (updated_by)
                REFERENCES admin_users (id)
                ON DELETE SET NULL
        )
        """
    )

    hero_slide_columns = {
        row["name"]
        for row in cursor.execute(
            "PRAGMA table_info(homepage_hero_slides)"
        ).fetchall()
    }

    if "project_title" not in hero_slide_columns:
        cursor.execute(
            """
            ALTER TABLE homepage_hero_slides
            ADD COLUMN project_title TEXT
            """
        )

    if "location" not in hero_slide_columns:
        cursor.execute(
            """
            ALTER TABLE homepage_hero_slides
            ADD COLUMN location TEXT
            """
        )

    # Preserve existing captions while moving to separate fields.
    existing_slides = cursor.execute(
        """
        SELECT id, caption, project_title, location
        FROM homepage_hero_slides
        """
    ).fetchall()

    for existing_slide in existing_slides:
        if existing_slide["project_title"] or existing_slide["location"]:
            continue

        caption = (existing_slide["caption"] or "").strip()

        if not caption:
            continue

        parts = re.split(r"\s+[—–-]\s+", caption, maxsplit=1)
        project_title = parts[0].strip()
        location = parts[1].strip() if len(parts) == 2 else ""

        cursor.execute(
            """
            UPDATE homepage_hero_slides
            SET project_title = ?, location = ?
            WHERE id = ?
            """,
            (
                project_title,
                location,
                existing_slide["id"],
            ),
        )

    hero_slide_count = cursor.execute(
        """
        SELECT COUNT(*) AS total
        FROM homepage_hero_slides
        """
    ).fetchone()[0]

    if hero_slide_count == 0:
        existing_caption = cursor.execute(
            """
            SELECT hero_caption
            FROM homepage_settings
            WHERE id = 1
            """
        ).fetchone()

        initial_caption = existing_caption[0] if existing_caption else ""
        now = datetime.now(UTC).isoformat(timespec="seconds")

        cursor.execute(
            """
            INSERT INTO homepage_hero_slides (
                filename,
                alt_text,
                caption,
                display_order,
                is_active,
                is_builtin,
                created_at,
                updated_at
            )
            VALUES (?, ?, ?, 0, 1, 1, ?, ?)
            """,
            (
                "img/website_cover.jpg",
                "Completed roofing project by Testa Roofing",
                initial_caption,
                now,
                now,
            ),
        )

    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS site_settings (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            public_name TEXT NOT NULL DEFAULT 'Testa Roofing',
            legal_name TEXT NOT NULL DEFAULT 'Absolute Roof Solutions',
            phone_display TEXT NOT NULL DEFAULT '(330) 726-6484',
            phone_link TEXT NOT NULL DEFAULT '+13307266484',
            public_email TEXT NOT NULL DEFAULT 'info@testaroofing.com',
            address_line_1 TEXT,
            address_line_2 TEXT,
            service_area_summary TEXT NOT NULL
                DEFAULT 'Northeast Ohio & Western Pennsylvania',
            facebook_url TEXT,
            instagram_url TEXT,
            linkedin_url TEXT,
            youtube_url TEXT,
            updated_at TEXT NOT NULL,
            updated_by INTEGER,
            FOREIGN KEY (updated_by)
                REFERENCES admin_users (id)
                ON DELETE SET NULL
        )
        """
    )

    cursor.execute(
        """
        INSERT OR IGNORE INTO site_settings (
            id,
            public_name,
            legal_name,
            phone_display,
            phone_link,
            public_email,
            service_area_summary,
            updated_at
        )
        VALUES (
            1,
            'Testa Roofing',
            'Absolute Roof Solutions',
            '(330) 726-6484',
            '+13307266484',
            'info@testaroofing.com',
            'Northeast Ohio & Western Pennsylvania',
            ?
        )
        """,
        (datetime.now(UTC).isoformat(timespec="seconds"),),
    )

    # ---------------------------------------------------------
    # COMPANY PERSONNEL
    # ---------------------------------------------------------

    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS company_personnel (
            id INTEGER PRIMARY KEY AUTOINCREMENT,

            first_name TEXT NOT NULL,
            last_name TEXT NOT NULL,

            job_title TEXT,

            email TEXT,
            phone TEXT,

            worker_type TEXT NOT NULL DEFAULT 'employee',
            pay_type TEXT NOT NULL DEFAULT 'hourly',
            hourly_rate REAL,

            is_salesperson INTEGER NOT NULL DEFAULT 0,
            is_active INTEGER NOT NULL DEFAULT 1,

            admin_user_id INTEGER,

            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,

            FOREIGN KEY (admin_user_id)
                REFERENCES admin_users (id)
                ON DELETE SET NULL,

            CHECK (
                worker_type IN (
                    'employee',
                    '1099_contractor'
                )
            ),

            CHECK (
                pay_type IN (
                    'hourly',
                    'salary'
                )
            ),

            CHECK (
                hourly_rate IS NULL
                OR hourly_rate >= 0
            )
        )
        """
    )

    cursor.execute(
        """
        CREATE INDEX IF NOT EXISTS idx_company_personnel_active
        ON company_personnel (is_active)
        """
    )

    cursor.execute(
        """
        CREATE INDEX IF NOT EXISTS idx_company_personnel_salesperson
        ON company_personnel (
            is_salesperson,
            is_active
        )
        """
    )

    personnel_columns = {
        row["name"]
        for row in cursor.execute(
            "PRAGMA table_info(company_personnel)"
        ).fetchall()
    }

    if "is_time_worker" not in personnel_columns:
        cursor.execute(
            """
            ALTER TABLE company_personnel
            ADD COLUMN is_time_worker INTEGER
            NOT NULL DEFAULT 0
            """
        )

    if "worker_type" not in personnel_columns:
        cursor.execute(
            """
            ALTER TABLE company_personnel
            ADD COLUMN worker_type TEXT
            NOT NULL DEFAULT 'employee'
            CHECK (
                worker_type IN (
                    'employee',
                    '1099_contractor'
                )
            )
            """
        )

    if "pay_type" not in personnel_columns:
        cursor.execute(
            """
            ALTER TABLE company_personnel
            ADD COLUMN pay_type TEXT
            NOT NULL DEFAULT 'hourly'
            CHECK (
                pay_type IN (
                    'hourly',
                    'salary'
                )
            )
            """
        )

    if "hourly_rate" not in personnel_columns:
        cursor.execute(
            """
            ALTER TABLE company_personnel
            ADD COLUMN hourly_rate REAL
            CHECK (
                hourly_rate IS NULL
                OR hourly_rate >= 0
            )
            """
        )

    cursor.execute(
        """
        CREATE INDEX IF NOT EXISTS idx_company_personnel_time_worker
        ON company_personnel (
            is_time_worker,
            is_active
        )
        """
    )

    # ---------------------------------------------------------
    # CUSTOMERS
    # ---------------------------------------------------------

    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS customers (
            id INTEGER PRIMARY KEY AUTOINCREMENT,

            customer_type TEXT,

            commercial_name TEXT,

            is_general_contractor INTEGER
                NOT NULL DEFAULT 0,

            address_line_1 TEXT,
            address_line_2 TEXT,
            city TEXT,
            state TEXT,
            postal_code TEXT,

            default_salesperson_id INTEGER,

            uses_third_party_billing INTEGER
                NOT NULL DEFAULT 0,

            default_billing_customer_id INTEGER,

            display_name TEXT,

            quickbooks_environment TEXT,
            quickbooks_realm_id TEXT,
            quickbooks_customer_id TEXT,
            quickbooks_parent_customer_id TEXT,
            quickbooks_fully_qualified_name TEXT,
            quickbooks_sync_token TEXT,
            quickbooks_last_synced_at TEXT,

            parent_customer_id INTEGER,

            needs_review INTEGER
                NOT NULL DEFAULT 0,

            review_notes TEXT,

            status TEXT NOT NULL DEFAULT 'active',

            notes TEXT,

            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,

            FOREIGN KEY (default_salesperson_id)
                REFERENCES company_personnel (id)
                ON DELETE SET NULL,

            FOREIGN KEY (default_billing_customer_id)
                REFERENCES customers (id)
                ON DELETE SET NULL,

            FOREIGN KEY (parent_customer_id)
                REFERENCES customers (id)
                ON DELETE SET NULL,

            CHECK (
                customer_type IN (
                    'residential',
                    'commercial'
                )
            ),

            CHECK (
                status IN (
                    'active',
                    'inactive'
                )
            ),

            CHECK (
                customer_type != 'commercial'
                OR (
                    commercial_name IS NOT NULL
                    AND TRIM(commercial_name) != ''
                )
            )
        )
        """
    )

    customer_columns = {
        row["name"]
        for row in cursor.execute(
            "PRAGMA table_info(customers)"
        ).fetchall()
    }

    if "display_name" not in customer_columns:
        cursor.execute(
            """
            ALTER TABLE customers
            ADD COLUMN display_name TEXT
            """
        )

    if "quickbooks_environment" not in customer_columns:
        cursor.execute(
            """
            ALTER TABLE customers
            ADD COLUMN quickbooks_environment TEXT
            """
        )

    if "quickbooks_realm_id" not in customer_columns:
        cursor.execute(
            """
            ALTER TABLE customers
            ADD COLUMN quickbooks_realm_id TEXT
            """
        )

    if "quickbooks_parent_customer_id" not in customer_columns:
        cursor.execute(
            """
            ALTER TABLE customers
            ADD COLUMN quickbooks_parent_customer_id TEXT
            """
        )

    if "quickbooks_fully_qualified_name" not in customer_columns:
        cursor.execute(
            """
            ALTER TABLE customers
            ADD COLUMN quickbooks_fully_qualified_name TEXT
            """
        )

    if "quickbooks_sync_token" not in customer_columns:
        cursor.execute(
            """
            ALTER TABLE customers
            ADD COLUMN quickbooks_sync_token TEXT
            """
        )

    if "quickbooks_last_synced_at" not in customer_columns:
        cursor.execute(
            """
            ALTER TABLE customers
            ADD COLUMN quickbooks_last_synced_at TEXT
            """
        )

    if "parent_customer_id" not in customer_columns:
        cursor.execute(
            """
            ALTER TABLE customers
            ADD COLUMN parent_customer_id INTEGER
            REFERENCES customers(id)
            ON DELETE SET NULL
            """
        )

    if "needs_review" not in customer_columns:
        cursor.execute(
            """
            ALTER TABLE customers
            ADD COLUMN needs_review INTEGER
            NOT NULL DEFAULT 0
            """
        )

    if "review_notes" not in customer_columns:
        cursor.execute(
            """
            ALTER TABLE customers
            ADD COLUMN review_notes TEXT
            """
        )

    customer_columns = {
        row["name"]: row
        for row in cursor.execute(
            "PRAGMA table_info(customers)"
        ).fetchall()
    }

    customer_nullable_fields = (
        "customer_type",
        "commercial_name",
        "address_line_1",
        "address_line_2",
        "city",
        "state",
        "postal_code",
        "default_salesperson_id",
        "default_billing_customer_id",
        "display_name",
        "quickbooks_environment",
        "quickbooks_realm_id",
        "quickbooks_customer_id",
        "quickbooks_parent_customer_id",
        "quickbooks_fully_qualified_name",
        "quickbooks_sync_token",
        "quickbooks_last_synced_at",
        "parent_customer_id",
        "review_notes",
        "notes",
    )

    customers_need_nullable_migration = any(
        (
            field_name in customer_columns
            and customer_columns[
                field_name
            ]["notnull"] == 1
        )
        for field_name in customer_nullable_fields
    )

    if customers_need_nullable_migration:
        connection.commit()

        connection.execute(
            "PRAGMA foreign_keys = OFF"
        )

        cursor.execute(
            """
            CREATE TABLE customers_rebuilt (
                id INTEGER PRIMARY KEY AUTOINCREMENT,

                customer_type TEXT,

                commercial_name TEXT,

                is_general_contractor INTEGER
                    NOT NULL DEFAULT 0,

                address_line_1 TEXT,
                address_line_2 TEXT,
                city TEXT,
                state TEXT,
                postal_code TEXT,

                default_salesperson_id INTEGER,

                uses_third_party_billing INTEGER
                    NOT NULL DEFAULT 0,

                default_billing_customer_id INTEGER,

                display_name TEXT,

                quickbooks_environment TEXT,
                quickbooks_realm_id TEXT,
                quickbooks_customer_id TEXT,
                quickbooks_parent_customer_id TEXT,
                quickbooks_fully_qualified_name TEXT,
                quickbooks_sync_token TEXT,
                quickbooks_last_synced_at TEXT,

                parent_customer_id INTEGER,

                needs_review INTEGER
                    NOT NULL DEFAULT 0,

                review_notes TEXT,

                status TEXT NOT NULL DEFAULT 'active',

                notes TEXT,

                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,

                FOREIGN KEY (default_salesperson_id)
                    REFERENCES company_personnel (id)
                    ON DELETE SET NULL,

                FOREIGN KEY (default_billing_customer_id)
                    REFERENCES customers_rebuilt (id)
                    ON DELETE SET NULL,

                FOREIGN KEY (parent_customer_id)
                    REFERENCES customers_rebuilt (id)
                    ON DELETE SET NULL,

                CHECK (
                    customer_type IN (
                        'residential',
                        'commercial'
                    )
                ),

                CHECK (
                    status IN (
                        'active',
                        'inactive'
                    )
                ),

                CHECK (
                    customer_type != 'commercial'
                    OR (
                        commercial_name IS NOT NULL
                        AND TRIM(commercial_name) != ''
                    )
                )
            )
            """
        )

        cursor.execute(
            """
            INSERT INTO customers_rebuilt (
                id,
                customer_type,
                commercial_name,
                is_general_contractor,
                address_line_1,
                address_line_2,
                city,
                state,
                postal_code,
                default_salesperson_id,
                uses_third_party_billing,
                default_billing_customer_id,
                display_name,
                quickbooks_environment,
                quickbooks_realm_id,
                quickbooks_customer_id,
                quickbooks_parent_customer_id,
                quickbooks_fully_qualified_name,
                quickbooks_sync_token,
                quickbooks_last_synced_at,
                parent_customer_id,
                needs_review,
                review_notes,
                status,
                notes,
                created_at,
                updated_at
            )
            SELECT
                id,
                customer_type,
                commercial_name,
                is_general_contractor,
                address_line_1,
                address_line_2,
                city,
                state,
                postal_code,
                default_salesperson_id,
                uses_third_party_billing,
                default_billing_customer_id,
                display_name,
                quickbooks_environment,
                quickbooks_realm_id,
                quickbooks_customer_id,
                quickbooks_parent_customer_id,
                quickbooks_fully_qualified_name,
                quickbooks_sync_token,
                quickbooks_last_synced_at,
                parent_customer_id,
                needs_review,
                review_notes,
                status,
                notes,
                created_at,
                updated_at
            FROM customers
            """
        )

        cursor.execute(
            """
            DROP TABLE customers
            """
        )

        cursor.execute(
            """
            ALTER TABLE customers_rebuilt
            RENAME TO customers
            """
        )

        connection.commit()

        connection.execute(
            "PRAGMA foreign_keys = ON"
        )

    cursor.execute(
        """
        CREATE INDEX IF NOT EXISTS idx_customers_type
        ON customers (customer_type)
        """
    )

    cursor.execute(
        """
        CREATE INDEX IF NOT EXISTS idx_customers_commercial_name
        ON customers (commercial_name)
        """
    )

    cursor.execute(
        """
        CREATE INDEX IF NOT EXISTS idx_customers_salesperson
        ON customers (default_salesperson_id)
        """
    )

    cursor.execute(
        """
        CREATE INDEX IF NOT EXISTS idx_customers_status
        ON customers (status)
        """
    )

    cursor.execute(
        """
        CREATE INDEX IF NOT EXISTS idx_customers_general_contractor
        ON customers (
            is_general_contractor,
            status
        )
        """
    )

    cursor.execute(
        """
        CREATE INDEX IF NOT EXISTS idx_customers_quickbooks
        ON customers (quickbooks_customer_id)
        """
    )

    cursor.execute(
        """
        CREATE INDEX IF NOT EXISTS idx_customers_display_name
        ON customers (display_name)
        """
    )

    cursor.execute(
        """
        CREATE UNIQUE INDEX IF NOT EXISTS
            idx_customers_quickbooks_identity
        ON customers (
            quickbooks_environment,
            quickbooks_realm_id,
            quickbooks_customer_id
        )
        WHERE quickbooks_customer_id IS NOT NULL
          AND quickbooks_customer_id != ''
        """
    )

    cursor.execute(
        """
        CREATE INDEX IF NOT EXISTS idx_customers_parent
        ON customers (parent_customer_id)
        """
    )

    cursor.execute(
        """
        CREATE INDEX IF NOT EXISTS idx_customers_quickbooks_parent
        ON customers (quickbooks_parent_customer_id)
        """
    )

    # ---------------------------------------------------------
    # CUSTOMER CONTACTS
    # ---------------------------------------------------------

    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS customer_contacts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,

            customer_id INTEGER NOT NULL,

            first_name TEXT,
            last_name TEXT,

            job_title TEXT,

            phone TEXT,
            phone_type TEXT,

            email TEXT,

            is_primary INTEGER NOT NULL DEFAULT 0,
            is_billing_contact INTEGER NOT NULL DEFAULT 0,
            is_active INTEGER NOT NULL DEFAULT 1,

            notes TEXT,

            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,

            FOREIGN KEY (customer_id)
                REFERENCES customers (id)
                ON DELETE CASCADE,

            CHECK (
                phone_type IN (
                    'home',
                    'mobile',
                    'work'
                )
            )
        )
        """
    )

    cursor.execute(
        """
        CREATE INDEX IF NOT EXISTS idx_customer_contacts_customer
        ON customer_contacts (
            customer_id,
            is_active
        )
        """
    )

    customer_contact_columns = {
        row["name"]: row
        for row in cursor.execute(
            "PRAGMA table_info(customer_contacts)"
        ).fetchall()
    }

    customer_contact_nullable_fields = (
        "first_name",
        "last_name",
        "job_title",
        "phone",
        "phone_type",
        "email",
        "notes",
    )

    customer_contacts_need_nullable_migration = any(
        (
            field_name in customer_contact_columns
            and customer_contact_columns[
                field_name
            ]["notnull"] == 1
        )
        for field_name in (
            customer_contact_nullable_fields
        )
    )

    if customer_contacts_need_nullable_migration:
        cursor.execute(
            """
            ALTER TABLE customer_contacts
            RENAME TO customer_contacts_legacy
            """
        )

        cursor.execute(
            """
            CREATE TABLE customer_contacts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,

                customer_id INTEGER NOT NULL,

                first_name TEXT,
                last_name TEXT,

                job_title TEXT,

                phone TEXT,
                phone_type TEXT,

                email TEXT,

                is_primary INTEGER NOT NULL DEFAULT 0,
                is_billing_contact INTEGER
                    NOT NULL DEFAULT 0,
                is_active INTEGER NOT NULL DEFAULT 1,

                notes TEXT,

                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,

                FOREIGN KEY (customer_id)
                    REFERENCES customers (id)
                    ON DELETE CASCADE,

                CHECK (
                    phone_type IN (
                        'home',
                        'mobile',
                        'work'
                    )
                )
            )
            """
        )

        cursor.execute(
            """
            INSERT INTO customer_contacts (
                id,
                customer_id,
                first_name,
                last_name,
                job_title,
                phone,
                phone_type,
                email,
                is_primary,
                is_billing_contact,
                is_active,
                notes,
                created_at,
                updated_at
            )
            SELECT
                id,
                customer_id,
                first_name,
                last_name,
                job_title,
                phone,
                phone_type,
                email,
                is_primary,
                is_billing_contact,
                is_active,
                notes,
                created_at,
                updated_at
            FROM customer_contacts_legacy
            """
        )

        cursor.execute(
            """
            DROP TABLE customer_contacts_legacy
            """
        )

    cursor.execute(
        """
        CREATE UNIQUE INDEX IF NOT EXISTS
            idx_customer_contacts_one_primary
        ON customer_contacts (customer_id)
        WHERE is_primary = 1
        """
    )

    cursor.execute(
        """
        CREATE INDEX IF NOT EXISTS idx_customer_contacts_billing
        ON customer_contacts (
            customer_id,
            is_billing_contact
        )
        """
    )

    # ---------------------------------------------------------
    # WORK ORDERS
    # ---------------------------------------------------------

    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS work_orders (
            id INTEGER PRIMARY KEY AUTOINCREMENT,

            work_order_number INTEGER
                NOT NULL UNIQUE,

            customer_id INTEGER NOT NULL,
            customer_contact_id INTEGER,

            work_order_type TEXT NOT NULL,

            status TEXT NOT NULL
                DEFAULT 'open',

            scheduled_date TEXT,

            project_address_line_1 TEXT,
            project_address_line_2 TEXT,
            project_city TEXT,
            project_state TEXT,
            project_postal_code TEXT,

            work_description TEXT,
            scope_of_work TEXT,
            estimated_materials TEXT,
            internal_notes TEXT,

            source_estimate_id INTEGER,

            created_by INTEGER,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,

            FOREIGN KEY (customer_id)
                REFERENCES customers (id)
                ON DELETE RESTRICT,

            FOREIGN KEY (customer_contact_id)
                REFERENCES customer_contacts (id)
                ON DELETE SET NULL,

            FOREIGN KEY (created_by)
                REFERENCES admin_users (id)
                ON DELETE SET NULL,

            CHECK (
                status IN (
                    'open',
                    'scheduled',
                    'in_progress',
                    'completed',
                    'cancelled'
                )
            )
        )
        """
    )

    cursor.execute(
        """
        CREATE INDEX IF NOT EXISTS idx_work_orders_customer
        ON work_orders (
            customer_id,
            work_order_number
        )
        """
    )

    cursor.execute(
        """
        CREATE INDEX IF NOT EXISTS idx_work_orders_status
        ON work_orders (
            status,
            scheduled_date
        )
        """
    )

    cursor.execute(
        """
        CREATE INDEX IF NOT EXISTS idx_work_orders_scheduled
        ON work_orders (
            scheduled_date
        )
        """
    )

    cursor.execute(
        """
        CREATE INDEX IF NOT EXISTS idx_work_orders_contact
        ON work_orders (
            customer_contact_id
        )
        """
    )

    work_order_columns = {
        row["name"]
        for row in cursor.execute(
            "PRAGMA table_info(work_orders)"
        ).fetchall()
    }

    if "original_selling_price" not in work_order_columns:
        cursor.execute(
            """
            ALTER TABLE work_orders
            ADD COLUMN original_selling_price REAL
            """
        )

    if "total_onsite_hours" not in work_order_columns:
        cursor.execute(
            """
            ALTER TABLE work_orders
            ADD COLUMN total_onsite_hours REAL
            """
        )

    if "total_travel_hours" not in work_order_columns:
        cursor.execute(
            """
            ALTER TABLE work_orders
            ADD COLUMN total_travel_hours REAL
            """
        )

    if "total_labor_hours" not in work_order_columns:
        cursor.execute(
            """
            ALTER TABLE work_orders
            ADD COLUMN total_labor_hours REAL
            NOT NULL DEFAULT 0
            """
        )

    if "subcontractor_used" not in work_order_columns:
        cursor.execute(
            """
            ALTER TABLE work_orders
            ADD COLUMN subcontractor_used INTEGER
            NOT NULL DEFAULT 0
            """
        )

    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS
            work_order_change_orders (
                id INTEGER PRIMARY KEY AUTOINCREMENT,

                work_order_id INTEGER NOT NULL,

                change_order_number INTEGER NOT NULL,

                description TEXT NOT NULL,

                amount REAL NOT NULL,

                status TEXT NOT NULL
                    DEFAULT 'approved',

                approved_date TEXT,

                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,

                FOREIGN KEY (work_order_id)
                    REFERENCES work_orders (id)
                    ON DELETE CASCADE,

                UNIQUE (
                    work_order_id,
                    change_order_number
                ),

                CHECK (
                    change_order_number >= 1
                ),

                CHECK (
                    status IN (
                        'draft',
                        'sent',
                        'approved',
                        'declined'
                    )
                )
            )
        """
    )

    cursor.execute(
        """
        CREATE INDEX IF NOT EXISTS
            idx_work_order_change_orders_work_order
        ON work_order_change_orders (
            work_order_id,
            change_order_number
        )
        """
    )

    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS
            work_order_subcontractors (
                id INTEGER PRIMARY KEY AUTOINCREMENT,

                work_order_id INTEGER NOT NULL,

                subcontractor_name TEXT NOT NULL,

                scope_description TEXT,

                pricing_basis TEXT,

                estimated_cost REAL,
                actual_cost REAL,

                notes TEXT,

                display_order INTEGER
                    NOT NULL DEFAULT 0,

                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,

                FOREIGN KEY (work_order_id)
                    REFERENCES work_orders (id)
                    ON DELETE CASCADE,

                CHECK (
                    estimated_cost IS NULL
                    OR estimated_cost >= 0
                ),

                CHECK (
                    actual_cost IS NULL
                    OR actual_cost >= 0
                ),

                CHECK (
                    pricing_basis IS NULL
                    OR pricing_basis IN (
                        'Per SQ',
                        'Per SF',
                        'Per LF',
                        'Per Unit',
                        'Lump Sum',
                        'Other'
                    )
                )
            )
        """
    )

    cursor.execute(
        """
        CREATE INDEX IF NOT EXISTS
            idx_work_order_subcontractors_work_order
        ON work_order_subcontractors (
            work_order_id,
            display_order,
            id
        )
        """
    )

    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS work_order_materials (
            id INTEGER PRIMARY KEY AUTOINCREMENT,

            work_order_id INTEGER NOT NULL,

            material_name TEXT NOT NULL,

            quantity REAL NOT NULL DEFAULT 0,

            unit TEXT,

            unit_cost REAL NOT NULL DEFAULT 0,

            display_order INTEGER NOT NULL DEFAULT 0,

            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,

            FOREIGN KEY (work_order_id)
                REFERENCES work_orders (id)
                ON DELETE CASCADE,

            CHECK (
                quantity >= 0
            ),

            CHECK (
                unit_cost >= 0
            )
        )
        """
    )

    cursor.execute(
        """
        CREATE INDEX IF NOT EXISTS idx_work_order_materials_work_order
        ON work_order_materials (
            work_order_id,
            display_order,
            id
        )
        """
    )

    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS
            work_order_unplanned_materials (
                id INTEGER PRIMARY KEY AUTOINCREMENT,

                work_order_id INTEGER NOT NULL,

                material_name TEXT NOT NULL,

                unit TEXT,

                display_order INTEGER NOT NULL DEFAULT 0,

                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,

                FOREIGN KEY (work_order_id)
                    REFERENCES work_orders (id)
                    ON DELETE CASCADE
            )
        """
    )

    cursor.execute(
        """
        CREATE INDEX IF NOT EXISTS
            idx_work_order_unplanned_materials_work_order
        ON work_order_unplanned_materials (
            work_order_id,
            display_order,
            id
        )
        """
    )

    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS work_order_materials_used (
            id INTEGER PRIMARY KEY AUTOINCREMENT,

            work_order_id INTEGER NOT NULL,

            invoice_number TEXT,

            material_name TEXT NOT NULL,

            quantity REAL NOT NULL DEFAULT 0,

            unit TEXT,

            unit_cost REAL NOT NULL DEFAULT 0,

            display_order INTEGER NOT NULL DEFAULT 0,

            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,

            FOREIGN KEY (work_order_id)
                REFERENCES work_orders (id)
                ON DELETE CASCADE,

            CHECK (
                quantity >= 0
            ),

            CHECK (
                unit_cost >= 0
            )
        )
        """
    )

    cursor.execute(
        """
        CREATE INDEX IF NOT EXISTS
            idx_work_order_materials_used_work_order
        ON work_order_materials_used (
            work_order_id,
            display_order,
            id
        )
        """
    )

    material_used_columns = {
        row["name"]
        for row in cursor.execute(
            "PRAGMA table_info(work_order_materials_used)"
        ).fetchall()
    }

    if "estimated_material_id" not in material_used_columns:
        cursor.execute(
            """
            ALTER TABLE work_order_materials_used
            ADD COLUMN estimated_material_id INTEGER
            """
        )

    if "unplanned_material_id" not in material_used_columns:
        cursor.execute(
            """
            ALTER TABLE work_order_materials_used
            ADD COLUMN unplanned_material_id INTEGER
            """
        )

    cursor.execute(
        """
        CREATE INDEX IF NOT EXISTS
            idx_work_order_materials_used_estimated_material
        ON work_order_materials_used (
            estimated_material_id
        )
        """
    )

    cursor.execute(
        """
        CREATE INDEX IF NOT EXISTS
            idx_work_order_materials_used_unplanned_material
        ON work_order_materials_used (
            unplanned_material_id
        )
        """
    )

    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS work_order_photos (
            id INTEGER PRIMARY KEY AUTOINCREMENT,

            work_order_id INTEGER NOT NULL,

            filename TEXT NOT NULL,
            thumbnail_filename TEXT NOT NULL,
            original_filename TEXT,

            uploaded_by INTEGER,

            created_at TEXT NOT NULL,

            FOREIGN KEY (work_order_id)
                REFERENCES work_orders (id)
                ON DELETE CASCADE,

            FOREIGN KEY (uploaded_by)
                REFERENCES admin_users (id)
                ON DELETE SET NULL
        )
        """
    )

    cursor.execute(
        """
        CREATE INDEX IF NOT EXISTS idx_work_order_photos_work_order
        ON work_order_photos (
            work_order_id,
            created_at,
            id
        )
        """
    )

    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS work_order_time_entries (
            id INTEGER PRIMARY KEY AUTOINCREMENT,

            work_order_id INTEGER NOT NULL,
            personnel_id INTEGER NOT NULL,

            work_date TEXT NOT NULL,

            onsite_hours REAL NOT NULL DEFAULT 0,
            travel_hours REAL NOT NULL DEFAULT 0,
            lunch_hours REAL NOT NULL DEFAULT 0,
            total_hours REAL NOT NULL DEFAULT 0,

            is_double_time INTEGER NOT NULL DEFAULT 0,

            straight_time_hours REAL NOT NULL DEFAULT 0,
            overtime_hours REAL NOT NULL DEFAULT 0,
            double_time_hours REAL NOT NULL DEFAULT 0,

            pay_type_snapshot TEXT,
            hourly_rate_snapshot REAL,
            overtime_multiplier_snapshot REAL,
            double_time_multiplier_snapshot REAL,

            notes TEXT,

            entered_by INTEGER,

            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,

            FOREIGN KEY (work_order_id)
                REFERENCES work_orders (id)
                ON DELETE CASCADE,

            FOREIGN KEY (personnel_id)
                REFERENCES company_personnel (id)
                ON DELETE RESTRICT,

            FOREIGN KEY (entered_by)
                REFERENCES admin_users (id)
                ON DELETE SET NULL,

            CHECK (onsite_hours >= 0),
            CHECK (travel_hours >= 0),
            CHECK (lunch_hours >= 0),
            CHECK (total_hours >= 0),

            CHECK (
                is_double_time IN (0, 1)
            ),

            CHECK (
                straight_time_hours >= 0
            ),

            CHECK (
                overtime_hours >= 0
            ),

            CHECK (
                double_time_hours >= 0
            ),

            CHECK (
                pay_type_snapshot IS NULL
                OR pay_type_snapshot IN (
                    'hourly',
                    'salary'
                )
            ),

            CHECK (
                hourly_rate_snapshot IS NULL
                OR hourly_rate_snapshot >= 0
            ),

            CHECK (
                overtime_multiplier_snapshot IS NULL
                OR overtime_multiplier_snapshot >= 0
            ),

            CHECK (
                double_time_multiplier_snapshot IS NULL
                OR double_time_multiplier_snapshot >= 0
            )
        )
        """
    )

    work_order_time_entry_columns = {
        row["name"]
        for row in cursor.execute(
            "PRAGMA table_info(work_order_time_entries)"
        ).fetchall()
    }

    if "time_in" not in work_order_time_entry_columns:
        cursor.execute(
            """
            ALTER TABLE work_order_time_entries
            ADD COLUMN time_in TEXT
            """
        )

    if "time_out" not in work_order_time_entry_columns:
        cursor.execute(
            """
            ALTER TABLE work_order_time_entries
            ADD COLUMN time_out TEXT
            """
        )

    if "is_double_time" not in work_order_time_entry_columns:
        cursor.execute(
            """
            ALTER TABLE work_order_time_entries
            ADD COLUMN is_double_time INTEGER
            NOT NULL DEFAULT 0
            CHECK (
                is_double_time IN (0, 1)
            )
            """
        )

    if "straight_time_hours" not in work_order_time_entry_columns:
        cursor.execute(
            """
            ALTER TABLE work_order_time_entries
            ADD COLUMN straight_time_hours REAL
            NOT NULL DEFAULT 0
            CHECK (
                straight_time_hours >= 0
            )
            """
        )

    if "overtime_hours" not in work_order_time_entry_columns:
        cursor.execute(
            """
            ALTER TABLE work_order_time_entries
            ADD COLUMN overtime_hours REAL
            NOT NULL DEFAULT 0
            CHECK (
                overtime_hours >= 0
            )
            """
        )

    if "double_time_hours" not in work_order_time_entry_columns:
        cursor.execute(
            """
            ALTER TABLE work_order_time_entries
            ADD COLUMN double_time_hours REAL
            NOT NULL DEFAULT 0
            CHECK (
                double_time_hours >= 0
            )
            """
        )

    if "pay_type_snapshot" not in work_order_time_entry_columns:
        cursor.execute(
            """
            ALTER TABLE work_order_time_entries
            ADD COLUMN pay_type_snapshot TEXT
            CHECK (
                pay_type_snapshot IS NULL
                OR pay_type_snapshot IN (
                    'hourly',
                    'salary'
                )
            )
            """
        )

    if "hourly_rate_snapshot" not in work_order_time_entry_columns:
        cursor.execute(
            """
            ALTER TABLE work_order_time_entries
            ADD COLUMN hourly_rate_snapshot REAL
            CHECK (
                hourly_rate_snapshot IS NULL
                OR hourly_rate_snapshot >= 0
            )
            """
        )

    if "overtime_multiplier_snapshot" not in work_order_time_entry_columns:
        cursor.execute(
            """
            ALTER TABLE work_order_time_entries
            ADD COLUMN overtime_multiplier_snapshot REAL
            CHECK (
                overtime_multiplier_snapshot IS NULL
                OR overtime_multiplier_snapshot >= 0
            )
            """
        )

    if "double_time_multiplier_snapshot" not in work_order_time_entry_columns:
        cursor.execute(
            """
            ALTER TABLE work_order_time_entries
            ADD COLUMN double_time_multiplier_snapshot REAL
            CHECK (
                double_time_multiplier_snapshot IS NULL
                OR double_time_multiplier_snapshot >= 0
            )
            """
        )

    cursor.execute(
        """
        CREATE INDEX IF NOT EXISTS idx_work_order_time_entries_work_order
        ON work_order_time_entries (
            work_order_id,
            work_date,
            id
        )
        """
    )

    cursor.execute(
        """
        CREATE INDEX IF NOT EXISTS idx_work_order_time_entries_personnel
        ON work_order_time_entries (
            personnel_id,
            work_date,
            id
        )
        """
    )

    # ---------------------------------------------------------
    # QUICKBOOKS ONLINE CONNECTION
    # ---------------------------------------------------------

    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS quickbooks_connection (
            id INTEGER PRIMARY KEY CHECK (id = 1),

            environment TEXT NOT NULL,

            realm_id_encrypted TEXT NOT NULL,
            access_token_encrypted TEXT NOT NULL,
            refresh_token_encrypted TEXT NOT NULL,

            access_token_expires_at TEXT NOT NULL,
            refresh_token_expires_at TEXT,

            connected_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            connected_by INTEGER,

            FOREIGN KEY (connected_by)
                REFERENCES admin_users (id)
                ON DELETE SET NULL,

            CHECK (
                environment IN (
                    'sandbox',
                    'production'
                )
            )
        )
        """
    )

    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS admin_audit_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            admin_user_id INTEGER,
            action TEXT NOT NULL,
            category TEXT NOT NULL,
            entity_type TEXT,
            entity_id INTEGER,
            description TEXT NOT NULL,
            metadata_json TEXT,
            ip_address TEXT,
            user_agent TEXT,
            created_at TEXT NOT NULL,
            FOREIGN KEY (admin_user_id)
                REFERENCES admin_users (id)
                ON DELETE SET NULL
        )
        """
    )

    # ---------------------------------------------------------
    # QUICKBOOKS CUSTOMER IMPORT JOBS
    # ---------------------------------------------------------

    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS
            quickbooks_customer_import_jobs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,

                environment TEXT NOT NULL,
                quickbooks_realm_id TEXT NOT NULL,

                status TEXT NOT NULL DEFAULT 'pending',

                next_start_position INTEGER
                    NOT NULL DEFAULT 1,

                batch_size INTEGER
                    NOT NULL DEFAULT 100,

                processed_count INTEGER
                    NOT NULL DEFAULT 0,

                imported_count INTEGER
                    NOT NULL DEFAULT 0,

                updated_count INTEGER
                    NOT NULL DEFAULT 0,

                needs_review_count INTEGER
                    NOT NULL DEFAULT 0,

                total_customer_count INTEGER,

                last_batch_count INTEGER
                    NOT NULL DEFAULT 0,

                error_message TEXT,

                started_at TEXT,
                completed_at TEXT,
                failed_at TEXT,

                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,

                started_by INTEGER,

                FOREIGN KEY (started_by)
                    REFERENCES admin_users (id)
                    ON DELETE SET NULL,

                CHECK (
                    environment IN (
                        'sandbox',
                        'production'
                    )
                ),

                CHECK (
                    status IN (
                        'pending',
                        'running',
                        'completed',
                        'failed'
                    )
                )
            )
        """
    )

    cursor.execute(
        """
        CREATE INDEX IF NOT EXISTS
            idx_quickbooks_customer_import_jobs_status
        ON quickbooks_customer_import_jobs (
            status,
            created_at
        )
        """
    )

    cursor.execute(
        """
        CREATE INDEX IF NOT EXISTS
            idx_quickbooks_customer_import_jobs_environment
        ON quickbooks_customer_import_jobs (
            environment,
            quickbooks_realm_id,
            created_at
        )
        """
    )

    cursor.execute(
        """
        CREATE INDEX IF NOT EXISTS idx_admin_audit_log_created_at
        ON admin_audit_log (created_at DESC)
        """
    )

    connection.commit()
    connection.close()

# =========================================================
# ADMIN AUTHENTICATION
# =========================================================

VALID_ADMIN_ROLES = {"owner", "administrator", "editor"}


def current_timestamp():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def normalize_email(value):
    return value.strip().lower()


def get_current_admin_user():
    admin_user_id = session.get(
        "admin_user_id"
    )

    if not admin_user_id:
        return None

    connection = get_db_connection()

    admin_user = connection.execute(
        """
        SELECT
            id,
            first_name,
            last_name,
            email,
            role,
            is_active,
            account_status,
            session_version,
            email_verified,
            last_login,
            frozen_at,
            frozen_reason,
            frozen_by,
            disabled_at,
            disabled_reason,
            disabled_by
        FROM admin_users
        WHERE id = ?
        """,
        (admin_user_id,),
    ).fetchone()

    connection.close()

    return admin_user

ADMIN_PASSWORD_MIN_LENGTH = 16
PASSWORD_RESET_TOKEN_MINUTES = 15
PASSWORD_RESET_WINDOW_MINUTES = 30
PASSWORD_RESET_MAX_REQUESTS = 4


def validate_admin_password(password):
    if not password:
        return "A password is required."

    if len(password) < ADMIN_PASSWORD_MIN_LENGTH:
        return (
            f"Your password must contain at least "
            f"{ADMIN_PASSWORD_MIN_LENGTH} characters."
        )

    if len(password) > 128:
        return "Your password cannot exceed 128 characters."

    return None


def hash_password_reset_token(token):
    return hashlib.sha256(
        token.encode("utf-8")
    ).hexdigest()

ADMIN_INVITATION_HOURS = 24
MFA_CHALLENGE_MINUTES = 10
MFA_CHALLENGE_MAX_ATTEMPTS = 5

def get_mfa_cipher():
    encryption_key = os.getenv(
        "MFA_ENCRYPTION_KEY",
        "",
    ).strip()

    if not encryption_key:
        raise RuntimeError(
            "MFA_ENCRYPTION_KEY is not configured."
        )

    try:
        return Fernet(
            encryption_key.encode("utf-8")
        )
    except (ValueError, TypeError) as exc:
        raise RuntimeError(
            "MFA_ENCRYPTION_KEY is invalid."
        ) from exc


def encrypt_mfa_secret(secret):
    if not secret:
        return None

    return get_mfa_cipher().encrypt(
        secret.encode("utf-8")
    ).decode("utf-8")


def decrypt_mfa_secret(encrypted_secret):
    if not encrypted_secret:
        return None

    try:
        return get_mfa_cipher().decrypt(
            encrypted_secret.encode("utf-8")
        ).decode("utf-8")

    except InvalidToken as exc:
        raise RuntimeError(
            "The stored MFA secret could not be decrypted."
        ) from exc

def create_mfa_setup_data(
    email,
    secret,
):
    totp = pyotp.TOTP(secret)

    provisioning_uri = totp.provisioning_uri(
        name=email,
        issuer_name="Testa Roofing",
    )

    qr_image = qrcode.make(
        provisioning_uri
    )

    image_buffer = io.BytesIO()

    qr_image.save(
        image_buffer,
        format="PNG",
    )

    qr_code_base64 = base64.b64encode(
        image_buffer.getvalue()
    ).decode("utf-8")

    qr_code_data_uri = (
        "data:image/png;base64,"
        + qr_code_base64
    )

    return {
        "provisioning_uri": provisioning_uri,
        "qr_code_data_uri": qr_code_data_uri,
    }

def clear_pending_mfa_login():
    session.pop(
        "pending_admin_user_id",
        None,
    )

    session.pop(
        "pending_admin_session_version",
        None,
    )

    session.pop(
        "pending_admin_started_at",
        None,
    )

    session.pop(
        "pending_admin_attempts",
        None,
    )

    session.pop(
        "pending_admin_next",
        None,
    )

MFA_RECOVERY_CODE_COUNT = 10
MFA_RECOVERY_CODE_LENGTH = 12

MFA_RECOVERY_CODE_ALPHABET = (
    "ABCDEFGHJKLMNPQRSTUVWXYZ"
    "23456789"
)


def normalize_mfa_recovery_code(code):
    return (
        (code or "")
        .strip()
        .upper()
        .replace("-", "")
        .replace(" ", "")
    )


def generate_mfa_recovery_codes():
    recovery_codes = []

    for _ in range(
        MFA_RECOVERY_CODE_COUNT
    ):
        raw_code = "".join(
            secrets.choice(
                MFA_RECOVERY_CODE_ALPHABET
            )
            for _ in range(
                MFA_RECOVERY_CODE_LENGTH
            )
        )

        formatted_code = (
            f"{raw_code[:4]}-"
            f"{raw_code[4:8]}-"
            f"{raw_code[8:]}"
        )

        recovery_codes.append(
            formatted_code
        )

    return recovery_codes


def replace_mfa_recovery_codes(
    connection,
    admin_user_id,
    recovery_codes,
):
    connection.execute(
        """
        DELETE FROM admin_mfa_recovery_codes
        WHERE admin_user_id = ?
        """,
        (admin_user_id,),
    )

    now = current_timestamp()

    for recovery_code in recovery_codes:
        normalized_code = (
            normalize_mfa_recovery_code(
                recovery_code
            )
        )

        connection.execute(
            """
            INSERT INTO admin_mfa_recovery_codes (
                admin_user_id,
                code_hash,
                created_at
            )
            VALUES (?, ?, ?)
            """,
            (
                admin_user_id,
                generate_password_hash(
                    normalized_code
                ),
                now,
            ),
        )

def hash_admin_invitation_token(token):
    return hashlib.sha256(
        token.encode("utf-8")
    ).hexdigest()


def create_admin_invitation_token():
    return secrets.token_urlsafe(48)


def get_valid_admin_invitation(
    connection,
    raw_token,
):
    if not raw_token:
        return None

    token_hash = hash_admin_invitation_token(
        raw_token
    )

    invitation = connection.execute(
        """
        SELECT
            admin_invitations.*,
            inviter.first_name
                AS inviter_first_name,
            inviter.last_name
                AS inviter_last_name,
            inviter.email
                AS inviter_email
        FROM admin_invitations
        JOIN admin_users AS inviter
            ON inviter.id =
               admin_invitations.invited_by
        WHERE admin_invitations.token_hash = ?
        """,
        (token_hash,),
    ).fetchone()

    if invitation is None:
        return None

    if invitation["used_at"] is not None:
        return None

    if invitation["cancelled_at"] is not None:
        return None

    expires_at = datetime.fromisoformat(
        invitation["expires_at"]
    )

    if expires_at <= datetime.now(UTC):
        return None

    return invitation

def get_request_ip_address():
    forwarded_for = request.headers.get(
        "X-Forwarded-For",
        "",
    ).strip()

    if forwarded_for:
        return forwarded_for.split(",")[0].strip()

    return request.remote_addr or ""


def password_reset_request_allowed(
    connection,
    normalized_email,
    ip_address,
):
    cutoff = (
        datetime.now(UTC)
        - timedelta(minutes=PASSWORD_RESET_WINDOW_MINUTES)
    ).isoformat(timespec="seconds")

    email_request_count = connection.execute(
        """
        SELECT COUNT(*)
        FROM admin_password_reset_requests
        WHERE normalized_email = ?
          AND requested_at >= ?
        """,
        (
            normalized_email,
            cutoff,
        ),
    ).fetchone()[0]

    ip_request_count = connection.execute(
        """
        SELECT COUNT(*)
        FROM admin_password_reset_requests
        WHERE ip_address = ?
          AND requested_at >= ?
        """,
        (
            ip_address,
            cutoff,
        ),
    ).fetchone()[0]

    return (
        email_request_count < PASSWORD_RESET_MAX_REQUESTS
        and ip_request_count < PASSWORD_RESET_MAX_REQUESTS
    )


def record_password_reset_request(
    connection,
    normalized_email,
    ip_address,
):
    connection.execute(
        """
        INSERT INTO admin_password_reset_requests (
            normalized_email,
            ip_address,
            requested_at
        )
        VALUES (?, ?, ?)
        """,
        (
            normalized_email,
            ip_address,
            current_timestamp(),
        ),
    )


def create_admin_password_reset_token(
    connection,
    admin_user_id,
):
    now = datetime.now(UTC)
    expires_at = now + timedelta(
        minutes=PASSWORD_RESET_TOKEN_MINUTES
    )

    # Only the newest reset link remains valid.
    connection.execute(
        """
        UPDATE admin_password_reset_tokens
        SET invalidated_at = ?
        WHERE admin_user_id = ?
          AND used_at IS NULL
          AND invalidated_at IS NULL
        """,
        (
            now.isoformat(timespec="seconds"),
            admin_user_id,
        ),
    )

    raw_token = secrets.token_urlsafe(48)
    token_hash = hash_password_reset_token(raw_token)

    connection.execute(
        """
        INSERT INTO admin_password_reset_tokens (
            admin_user_id,
            token_hash,
            created_at,
            expires_at
        )
        VALUES (?, ?, ?, ?)
        """,
        (
            admin_user_id,
            token_hash,
            now.isoformat(timespec="seconds"),
            expires_at.isoformat(timespec="seconds"),
        ),
    )

    return raw_token


def get_valid_admin_password_reset(
    connection,
    raw_token,
):
    if not raw_token:
        return None

    token_hash = hash_password_reset_token(
        raw_token
    )

    reset_record = connection.execute(
        """
        SELECT
            admin_password_reset_tokens.*,
            admin_users.email,
            admin_users.first_name,
            admin_users.last_name,
            admin_users.password_hash,
            admin_users.is_active,
            admin_users.account_status,
            admin_users.session_version
        FROM admin_password_reset_tokens
        JOIN admin_users
            ON admin_users.id =
               admin_password_reset_tokens.admin_user_id
        WHERE admin_password_reset_tokens.token_hash = ?
        """,
        (token_hash,),
    ).fetchone()

    if reset_record is None:
        return None

    if reset_record["used_at"] is not None:
        return None

    if reset_record["invalidated_at"] is not None:
        return None

    if not reset_record["is_active"]:
        return None

    if reset_record["account_status"] != "active":
        return None

    expires_at = datetime.fromisoformat(
        reset_record["expires_at"]
    )

    if expires_at <= datetime.now(UTC):
        return None

    return reset_record

def invalidate_admin_reset_tokens(
    connection,
    admin_user_id,
    timestamp=None,
):
    if timestamp is None:
        timestamp = current_timestamp()

    connection.execute(
        """
        UPDATE admin_password_reset_tokens
        SET invalidated_at = ?
        WHERE admin_user_id = ?
          AND used_at IS NULL
          AND invalidated_at IS NULL
        """,
        (
            timestamp,
            admin_user_id,
        ),
    )

@app.context_processor
def inject_current_admin_user():
    return {
        "current_admin_user": get_current_admin_user()
    }

def write_audit_log(
    action,
    category,
    description,
    admin_user_id=None,
    entity_type=None,
    entity_id=None,
    metadata_json=None,
):
    if admin_user_id is None:
        admin_user_id = session.get("admin_user_id")

    connection = get_db_connection()
    connection.execute(
        """
        INSERT INTO admin_audit_log (
            admin_user_id,
            action,
            category,
            entity_type,
            entity_id,
            description,
            metadata_json,
            ip_address,
            user_agent,
            created_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            admin_user_id,
            action,
            category,
            entity_type,
            entity_id,
            description,
            metadata_json,
            request.headers.get("X-Forwarded-For", request.remote_addr),
            request.headers.get("User-Agent", "")[:500],
            current_timestamp(),
        ),
    )
    connection.commit()
    connection.close()


def admin_required(view_function):
    @wraps(view_function)
    def wrapped_view(*args, **kwargs):
        admin_user = get_current_admin_user()

        if admin_user is None:
            session.clear()

            flash(
                (
                    "Please sign in to access the "
                    "administration system."
                ),
                "error",
            )

            return redirect(
                url_for(
                    "admin_login",
                    next=request.path,
                )
            )

        stored_session_version = session.get(
            "admin_session_version"
        )

        account_is_available = bool(
            admin_user["is_active"]
            and admin_user["account_status"] == "active"
        )

        session_is_current = bool(
            stored_session_version is not None
            and stored_session_version
            == admin_user["session_version"]
        )

        if (
            not account_is_available
            or not session_is_current
        ):
            session.clear()

            flash(
                (
                    "Your administrator session is "
                    "no longer valid. Please sign in "
                    "again or contact the system owner."
                ),
                "error",
            )

            return redirect(
                url_for(
                    "admin_login",
                    next=request.path,
                )
            )

        return view_function(
            *args,
            **kwargs,
        )

    return wrapped_view

def owner_required(view_function):
    @wraps(view_function)
    def wrapped_view(*args, **kwargs):
        admin_user = get_current_admin_user()

        if admin_user is None:
            session.clear()

            flash(
                (
                    "Please sign in to access the "
                    "administration system."
                ),
                "error",
            )

            return redirect(
                url_for(
                    "admin_login",
                    next=request.path,
                )
            )

        stored_session_version = session.get(
            "admin_session_version"
        )

        account_is_available = bool(
            admin_user["is_active"]
            and admin_user["account_status"] == "active"
        )

        session_is_current = bool(
            stored_session_version is not None
            and stored_session_version
            == admin_user["session_version"]
        )

        if (
            not account_is_available
            or not session_is_current
        ):
            session.clear()

            flash(
                (
                    "Your administrator session is "
                    "no longer valid."
                ),
                "error",
            )

            return redirect(
                url_for("admin_login")
            )

        if admin_user["role"] != "owner":
            flash(
                (
                    "Only the system owner can access "
                    "that administration area."
                ),
                "error",
            )

            return redirect(
                url_for(
                    "admin_website_dashboard"
                )
            )

        return view_function(
            *args,
            **kwargs,
        )

    return wrapped_view

def roles_required(*allowed_roles):
    invalid_roles = set(allowed_roles) - VALID_ADMIN_ROLES

    if invalid_roles:
        raise ValueError(f"Unknown administrator roles: {invalid_roles}")

    def decorator(view_function):
        @wraps(view_function)
        @admin_required
        def wrapped_view(*args, **kwargs):
            admin_user = get_current_admin_user()

            if admin_user["role"] not in allowed_roles:
                abort(403)

            return view_function(*args, **kwargs)

        return wrapped_view

    return decorator


def get_csrf_token():
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_hex(32)

    return session["csrf_token"]


def validate_csrf_token():
    submitted_token = request.form.get("csrf_token", "")
    session_token = session.get("csrf_token", "")

    if not submitted_token or not session_token:
        abort(400)

    if not compare_digest(submitted_token, session_token):
        abort(400)


@app.context_processor
def inject_admin_context():
    return {
        "csrf_token": get_csrf_token,
        "current_admin_user": get_current_admin_user(),
    }


def is_safe_admin_redirect(target):
    return bool(target and target.startswith("/admin/") and not target.startswith("//"))


@app.cli.command("create-owner")
@click.option("--first-name", prompt="First name")
@click.option("--last-name", prompt="Last name")
@click.option("--email", prompt="Email address")
@click.password_option(confirmation_prompt=True)
def create_owner_command(first_name, last_name, email, password):
    """Create the first owner account or another approved owner."""
    first_name = first_name.strip()
    last_name = last_name.strip()
    email = normalize_email(email)

    if not first_name or not last_name:
        raise click.ClickException("First and last name are required.")

    if "@" not in email:
        raise click.ClickException("Enter a valid email address.")

    if len(password) < 12:
        raise click.ClickException(
            "The password must contain at least 12 characters."
        )

    connection = get_db_connection()
    existing_user = connection.execute(
        "SELECT id FROM admin_users WHERE email = ?",
        (email,),
    ).fetchone()

    if existing_user:
        connection.close()
        raise click.ClickException(
            "An administrator with that email address already exists."
        )

    now = current_timestamp()
    cursor = connection.execute(
        """
        INSERT INTO admin_users (
            first_name,
            last_name,
            email,
            password_hash,
            role,
            is_active,
            email_verified,
            created_at,
            updated_at
        )
        VALUES (?, ?, ?, ?, 'owner', 1, 1, ?, ?)
        """,
        (
            first_name,
            last_name,
            email,
            generate_password_hash(password),
            now,
            now,
        ),
    )
    owner_id = cursor.lastrowid

    connection.execute(
        """
        INSERT INTO admin_audit_log (
            admin_user_id,
            action,
            category,
            entity_type,
            entity_id,
            description,
            created_at
        )
        VALUES (?, 'owner_created', 'security', 'admin_user', ?, ?, ?)
        """,
        (
            owner_id,
            owner_id,
            f"Initial owner account created for {email}.",
            now,
        ),
    )

    connection.commit()
    connection.close()

    click.echo(f"Owner account created for {email}.")


# =========================================================
# PROJECT HELPERS
# =========================================================

def create_slug(value):
    value = value.strip().lower()
    value = re.sub(r"[^a-z0-9\s-]", "", value)
    value = re.sub(r"[\s_-]+", "-", value)
    return value.strip("-")


def create_unique_project_slug(connection, title, project_id=None):
    base_slug = create_slug(title)

    if not base_slug:
        base_slug = "project"

    slug = base_slug
    suffix = 2

    while True:
        if project_id is None:
            existing_project = connection.execute(
                """
                SELECT id
                FROM projects
                WHERE slug = ?
                """,
                (slug,),
            ).fetchone()
        else:
            existing_project = connection.execute(
                """
                SELECT id
                FROM projects
                WHERE slug = ?
                  AND id != ?
                """,
                (slug, project_id),
            ).fetchone()

        if existing_project is None:
            return slug

        slug = f"{base_slug}-{suffix}"
        suffix += 1


def normalize_project_status(value):
    if value == "published":
        return "published"

    return "draft"


def allowed_image_file(filename):
    return (
        "." in filename
        and filename.rsplit(".", 1)[1].lower() in ALLOWED_IMAGE_EXTENSIONS
    )


def public_website_upload_key(relative_path):
    """Translate a stored static upload reference into a restricted disk key."""
    if not relative_path or "\\" in relative_path:
        return None
    parts = relative_path.split("/")
    if len(parts) == 3 and parts[0] == "uploads" and parts[1] in (
        "homepage_hero", "learning_center"
    ):
        pass
    elif (
        len(parts) == 4 and parts[:2] == ["uploads", "projects"]
        and parts[2].isascii() and parts[2].isdigit()
    ):
        pass
    else:
        return None
    filename = parts[-1]
    if not filename or secure_filename(filename) != filename or not allowed_image_file(filename):
        return None
    return "/".join(parts[1:])


@app.route("/static/uploads/<path:filename>")
def public_website_upload(filename):
    """Serve public photos from persistent storage, with a legacy fallback."""
    key = public_website_upload_key("uploads/" + filename)
    if key is None:
        abort(404)
    for root in (WEBSITE_UPLOAD_ROOT, LEGACY_WEBSITE_UPLOAD_ROOT):
        if os.path.isfile(os.path.join(root, *key.split("/"))):
            return send_from_directory(root, key)
    abort(404)


def remove_public_website_upload(relative_path):
    """Delete only a public website image, never unrelated or private files."""
    key = public_website_upload_key(relative_path)
    if key is None:
        return
    for root in (WEBSITE_UPLOAD_ROOT, LEGACY_WEBSITE_UPLOAD_ROOT):
        file_path = os.path.join(root, *key.split("/"))
        if os.path.isfile(file_path):
            os.remove(file_path)


def get_project_upload_directory(project_id):
    return os.path.join(PROJECT_UPLOAD_ROOT, str(project_id))


def get_project_images(connection, project_id):
    return connection.execute(
        """
        SELECT *
        FROM project_images
        WHERE project_id = ?
        ORDER BY display_order ASC, id ASC
        """,
        (project_id,),
    ).fetchall()


def normalize_project_image_order(connection, project_id):
    images = connection.execute(
        """
        SELECT id
        FROM project_images
        WHERE project_id = ?
        ORDER BY display_order ASC, id ASC
        """,
        (project_id,),
    ).fetchall()

    for position, image in enumerate(images):
        connection.execute(
            """
            UPDATE project_images
            SET display_order = ?
            WHERE id = ?
              AND project_id = ?
            """,
            (position, image["id"], project_id),
        )


def get_project_form_data():
    return {
        "title": request.form.get("title", "").strip(),
        "project_type": request.form.get("project_type", "").strip(),
        "location_city": request.form.get("location_city", "").strip(),
        "location_state": request.form.get("location_state", "").strip(),
        "roofing_system": request.form.get("roofing_system", "").strip(),
        "manufacturer": request.form.get("manufacturer", "").strip(),
        "panel_profile": request.form.get("panel_profile", "").strip(),
        "color": request.form.get("color", "").strip(),
        "scope": request.form.get("scope", "").strip(),
        "completion_date": request.form.get("completion_date", "").strip(),
        "short_description": request.form.get(
            "short_description",
            "",
        ).strip(),
        "full_description": request.form.get(
            "full_description",
            "",
        ).strip(),
        "status": normalize_project_status(
            request.form.get("status", "draft")
        ),
        "is_featured": 1 if request.form.get("is_featured") else 0,
        "display_order": request.form.get("display_order", "0").strip(),
    }


def save_homepage_hero_image(uploaded_file):
    original_name = secure_filename(uploaded_file.filename or "")

    if not original_name or not allowed_image_file(original_name):
        return None

    extension = original_name.rsplit(".", 1)[1].lower()
    unique_name = (
        f"{datetime.now(UTC).strftime('%Y%m%d%H%M%S')}_"
        f"{secrets.token_hex(6)}.{extension}"
    )

    os.makedirs(HOMEPAGE_HERO_UPLOAD_ROOT, exist_ok=True)
    uploaded_file.save(os.path.join(HOMEPAGE_HERO_UPLOAD_ROOT, unique_name))

    return f"uploads/homepage_hero/{unique_name}"


def normalize_hero_slide_order(connection):
    slides = connection.execute(
        """
        SELECT id
        FROM homepage_hero_slides
        ORDER BY display_order ASC, id ASC
        """
    ).fetchall()

    for position, slide in enumerate(slides):
        connection.execute(
            "UPDATE homepage_hero_slides SET display_order = ? WHERE id = ?",
            (position, slide["id"]),
        )


@app.context_processor
def inject_site_settings():
    connection = get_db_connection()
    settings = connection.execute(
        "SELECT * FROM site_settings WHERE id = 1"
    ).fetchone()
    connection.close()
    return {"site_settings": settings}


# =========================================================
# PUBLIC ROUTES
# =========================================================

@app.route("/robots.txt")
def robots():
    return send_from_directory(app.static_folder, "robots.txt")

@app.errorhandler(404)
def page_not_found(error):
    return render_template("404.html"), 404

@app.route("/sitemap.xml")
def sitemap():
    connection = get_db_connection()

    published_projects = connection.execute(
        """
        SELECT slug, updated_at
        FROM projects
        WHERE status = 'published'
        ORDER BY updated_at DESC
        """
    ).fetchall()

    published_articles = connection.execute(
        f"""
        SELECT slug, updated_at
        FROM learning_articles
        WHERE {public_article_sql()}
        ORDER BY updated_at DESC
        """
    ).fetchall()

    connection.close()

    static_pages = [
        url_for("home", _external=True),
        url_for("roof_repair", _external=True),
        url_for("roof_restoration", _external=True),
        url_for("roof_replacement", _external=True),
        url_for("about", _external=True),
        url_for("service_areas", _external=True),
        url_for("contact", _external=True),
        url_for("public_projects", _external=True),
        url_for("public_learning_center", _external=True),
    ]

    project_pages = [
        {
            "loc": url_for(
                "public_project_detail",
                slug=project["slug"],
                _external=True,
            ),
            "lastmod": project["updated_at"][:10]
            if project["updated_at"]
            else None,
        }
        for project in published_projects
    ]

    article_pages = [
        {
            "loc": url_for(
                "public_learning_article",
                slug=article["slug"],
                _external=True,
            ),
            "lastmod": article["updated_at"][:10]
            if article["updated_at"]
            else None,
        }
        for article in published_articles
    ]

    xml = render_template(
        "sitemap.xml",
        static_pages=static_pages,
        project_pages=project_pages,
        article_pages=article_pages,
    )

    return Response(xml, mimetype="application/xml")

@app.route("/")
def home():
    connection = get_db_connection()

    hero_slides = connection.execute(
        """
        SELECT *
        FROM homepage_hero_slides
        WHERE is_active = 1
        ORDER BY display_order ASC, id ASC
        LIMIT ?
        """,
        (MAX_HOMEPAGE_HERO_SLIDES,),
    ).fetchall()

    featured_projects = connection.execute(
        """
        SELECT
            projects.*,
            project_images.filename AS cover_filename,
            project_images.alt_text AS cover_alt_text
        FROM projects
        LEFT JOIN project_images
            ON project_images.project_id = projects.id
           AND project_images.is_cover = 1
        WHERE projects.status = 'published'
        ORDER BY
            projects.is_featured DESC,
            projects.display_order ASC,
            projects.published_at DESC,
            projects.created_at DESC
        LIMIT 3
        """
    ).fetchall()

    latest_articles = connection.execute(
        f"""
        SELECT id, title, slug, summary, article_type, published_at
        FROM learning_articles
        WHERE {public_article_sql()}
        ORDER BY
            is_featured DESC,
            published_at DESC,
            created_at DESC
        LIMIT 3
        """
    ).fetchall()

    announcements = connection.execute(
        """
        SELECT * FROM homepage_announcements
        WHERE is_enabled = 1
          AND (starts_at_utc IS NULL OR julianday(starts_at_utc) <= julianday('now'))
          AND (ends_at_utc IS NULL OR julianday(ends_at_utc) > julianday('now'))
        ORDER BY id DESC
        """
    ).fetchall()
    connection.close()

    return render_template(
        "index.html",
        announcements=announcements,
        featured_projects=featured_projects,
        hero_slides=hero_slides,
        latest_articles=latest_articles,
    )


@app.route("/roof-repair")
def roof_repair():
    return render_template("repair.html")

@app.route("/roof-restoration")
def roof_restoration():
    return render_template("restoration.html")

@app.route("/roof-replacement")
def roof_replacement():
    return render_template("replacement.html")

@app.route("/about")
def about():
    return render_template("about.html")

@app.route("/service-areas")
def service_areas():
    return render_template("service_areas.html")

@app.route("/contact", methods=["GET", "POST"])
def contact():
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        company = request.form.get("company", "").strip()
        phone = request.form.get("phone", "").strip()
        email = request.form.get("email", "").strip()
        property_address = request.form.get("property_address", "").strip()
        city = request.form.get("city", "").strip()
        state = request.form.get("state", "").strip()
        building_type = request.form.get("building_type", "").strip()
        service_needed = request.form.get("service_needed", "").strip()
        message = request.form.get("message", "").strip()
        consent = request.form.get("consent", "").strip()

        required_fields_complete = all([
            name,
            phone,
            email,
            property_address,
            city,
            state,
            message,
        ])

        valid_state = state in {"OH", "PA"}

        if (
            not required_fields_complete
            or not valid_state
            or consent != "yes"
        ):
            flash("Please complete all required fields.", "error")
            return render_template(
                "contact.html",
                form_data=request.form,
            )

        try:
            send_contact_email(request.form)

        except (EmailConfigurationError, EmailDeliveryError):
            app.logger.exception(
                "The Request an Evaluation email could not be sent."
            )

            flash(
                "We could not send your request right now. "
                "Please call us or try again shortly.",
                "error",
            )

            return render_template(
                "contact.html",
                form_data=request.form,
            )

        return redirect(url_for("request_received"))

    return render_template("contact.html", form_data={})

@app.route("/request-received")
def request_received():
    return render_template("request_received.html")

@app.route("/projects")
def public_projects():
    connection = get_db_connection()

    projects = connection.execute(
        """
        SELECT
            projects.*,
            project_images.filename AS cover_filename,
            project_images.alt_text AS cover_alt_text
        FROM projects
        LEFT JOIN project_images
            ON project_images.project_id = projects.id
           AND project_images.is_cover = 1
        WHERE projects.status = 'published'
        ORDER BY
            projects.is_featured DESC,
            projects.display_order ASC,
            projects.published_at DESC,
            projects.created_at DESC
        """
    ).fetchall()

    connection.close()

    return render_template(
        "projects.html",
        projects=projects,
    )


@app.route("/projects/<slug>")
def public_project_detail(slug):
    connection = get_db_connection()

    project = connection.execute(
        """
        SELECT *
        FROM projects
        WHERE slug = ?
          AND status = 'published'
        """,
        (slug,),
    ).fetchone()

    if project is None:
        connection.close()
        abort(404)

    project_images = get_project_images(connection, project["id"])
    connection.close()

    return render_template(
        "project_detail.html",
        project=project,
        project_images=project_images,
    )


# =========================================================
# PUBLIC LEARNING CENTER
# =========================================================

def learning_article_select_sql():
    return """
        SELECT
            a.*,
            (
                SELECT GROUP_CONCAT(topic_name, '||')
                FROM (
                    SELECT t.name AS topic_name
                    FROM learning_article_topics lat
                    JOIN learning_topics t ON t.id = lat.topic_id
                    WHERE lat.article_id = a.id
                    ORDER BY t.display_order, t.name
                )
            ) AS topic_names
        FROM learning_articles a
    """


@app.route("/learning-center")
def public_learning_center():
    connection = get_db_connection()

    search_query = request.args.get("q", "").strip()
    selected_topic_slugs = [
        slug.strip()
        for slug in request.args.getlist("topic")
        if slug.strip()
    ]

    try:
        page = max(1, int(request.args.get("page", "1")))
    except ValueError:
        page = 1

    per_page = 9
    filters = [public_article_sql("a")]
    parameters = []

    if search_query:
        search_value = f"%{search_query}%"
        filters.append(
            """
            (
                a.title LIKE ?
                OR a.summary LIKE ?
                OR a.body LIKE ?
                OR a.focus_keyword LIKE ?
            )
            """
        )
        parameters.extend([search_value] * 4)

    if selected_topic_slugs:
        placeholders = ", ".join("?" for _ in selected_topic_slugs)
        filters.append(
            f"""
            EXISTS (
                SELECT 1
                FROM learning_article_topics selected_lat
                JOIN learning_topics selected_topic
                    ON selected_topic.id = selected_lat.topic_id
                WHERE selected_lat.article_id = a.id
                  AND selected_topic.slug IN ({placeholders})
            )
            """
        )
        parameters.extend(selected_topic_slugs)

    where_sql = " AND ".join(filters)

    total_articles = connection.execute(
        f"SELECT COUNT(*) AS total FROM learning_articles a WHERE {where_sql}",
        parameters,
    ).fetchone()["total"]

    total_pages = max(1, (total_articles + per_page - 1) // per_page)
    if page > total_pages:
        page = total_pages
    offset = (page - 1) * per_page

    articles = connection.execute(
        learning_article_select_sql()
        + f"""
        WHERE {where_sql}
        ORDER BY
            a.is_featured DESC,
            a.published_at DESC,
            a.created_at DESC
        LIMIT ? OFFSET ?
        """,
        [*parameters, per_page, offset],
    ).fetchall()

    featured_article = connection.execute(
        learning_article_select_sql()
        + f"""
        WHERE {public_article_sql("a")}
          AND a.is_featured = 1
        ORDER BY a.published_at DESC, a.created_at DESC
        LIMIT 1
        """
    ).fetchone()

    public_topics = connection.execute(
        """
        SELECT *
        FROM learning_topics
        WHERE is_active = 1
          AND show_as_public_filter = 1
        ORDER BY display_order, name
        """
    ).fetchall()

    connection.close()

    return render_template(
        "learning_center.html",
        articles=articles,
        featured_article=featured_article,
        public_topics=public_topics,
        search_query=search_query,
        selected_topic_slugs=selected_topic_slugs,
        total_articles=total_articles,
        page=page,
        total_pages=total_pages,
    )


@app.route("/learning-center/<slug>")
def public_learning_article(slug):
    connection = get_db_connection()

    article = connection.execute(
        f"""
        SELECT *
        FROM learning_articles
        WHERE slug = ?
          AND {public_article_sql()}
        """,
        (slug,),
    ).fetchone()

    if article is None:
        connection.close()
        abort(404)

    topics = connection.execute(
        """
        SELECT t.*
        FROM learning_topics t
        JOIN learning_article_topics lat ON lat.topic_id = t.id
        WHERE lat.article_id = ?
        ORDER BY t.display_order, t.name
        """,
        (article["id"],),
    ).fetchall()

    related_articles = connection.execute(
        f"""
        SELECT DISTINCT
            related.id,
            related.title,
            related.slug,
            related.summary,
            related.featured_image_url,
            related.featured_image_alt_text,
            related.published_at
        FROM learning_articles related
        JOIN learning_article_topics related_lat
            ON related_lat.article_id = related.id
        WHERE {public_article_sql("related")}
          AND related.id != ?
          AND related_lat.topic_id IN (
              SELECT topic_id
              FROM learning_article_topics
              WHERE article_id = ?
          )
        ORDER BY related.published_at DESC, related.created_at DESC
        LIMIT 3
        """,
        (article["id"], article["id"]),
    ).fetchall()

    connection.close()

    article_body_html = learning_body_html(article)

    return render_template(
        "learning_article.html",
        article=article,
        article_body_html=article_body_html,
        topics=topics,
        related_articles=related_articles,
    )

# =========================================================
# ADMIN LOGIN
# =========================================================

@app.route("/privacy")
def privacy_policy():
    return render_template(
        "privacy.html"
    )


@app.route("/terms")
def terms_of_use():
    return render_template(
        "terms.html"
    )

@app.route(
    "/admin/login",
    methods=["GET", "POST"],
)
def admin_login():
    if get_current_admin_user() is not None:
        return redirect(
            url_for("admin_website_dashboard")
        )

    if request.method == "POST":
        validate_csrf_token()

        submitted_email = normalize_email(
            request.form.get(
                "email",
                "",
            )
        )

        submitted_password = request.form.get(
            "password",
            "",
        )

        connection = get_db_connection()

        admin_user = connection.execute(
            """
            SELECT *
            FROM admin_users
            WHERE email = ?
            """,
            (submitted_email,),
        ).fetchone()

        password_succeeded = bool(
            admin_user
            and admin_user["is_active"]
            and admin_user["account_status"] == "active"
            and check_password_hash(
                admin_user["password_hash"],
                submitted_password,
            )
        )

        if password_succeeded:
            next_page = request.args.get(
                "next",
                "",
            )

            if not is_safe_admin_redirect(
                next_page
            ):
                next_page = ""

            needs_mfa_enrollment = bool(
                not admin_user["mfa_enabled"]
                or admin_user["mfa_reset_required"]
                or not admin_user["mfa_secret"]
            )

            connection.close()

            session.clear()

            session[
                "pending_admin_user_id"
            ] = admin_user["id"]

            session[
                "pending_admin_session_version"
            ] = admin_user["session_version"]

            session[
                "pending_admin_started_at"
            ] = datetime.now(
                UTC
            ).isoformat(
                timespec="seconds"
            )

            session[
                "pending_admin_attempts"
            ] = 0

            session[
                "pending_admin_next"
            ] = next_page

            session["csrf_token"] = (
                secrets.token_hex(32)
            )

            if needs_mfa_enrollment:
                session[
                    "pending_mfa_enrollment"
                ] = True

                write_audit_log(
                    action="mfa_enrollment_required",
                    category="security",
                    description=(
                        f'{admin_user["email"]} '
                        "passed password verification "
                        "and was sent to MFA enrollment."
                    ),
                    admin_user_id=admin_user["id"],
                    entity_type="admin_user",
                    entity_id=admin_user["id"],
                )

                return redirect(
                    url_for(
                        "admin_mfa_setup"
                    )
                )

            session[
                "pending_mfa_enrollment"
            ] = False

            write_audit_log(
                action="mfa_login_required",
                category="security",
                description=(
                    f'{admin_user["email"]} '
                    "passed password verification "
                    "and was sent to MFA."
                ),
                admin_user_id=admin_user["id"],
                entity_type="admin_user",
                entity_id=admin_user["id"],
            )

            return redirect(
                url_for(
                    "admin_mfa_challenge"
                )
            )

        connection.close()

        write_audit_log(
            action="login_failed",
            category="security",
            description=(
                "An unsuccessful sign-in attempt "
                "was made for "
                f"{submitted_email or 'a blank email address'}."
            ),
            admin_user_id=(
                admin_user["id"]
                if admin_user
                else None
            ),
            entity_type=(
                "admin_user"
                if admin_user
                else None
            ),
            entity_id=(
                admin_user["id"]
                if admin_user
                else None
            ),
        )

        flash(
            (
                "The email address or password "
                "was incorrect."
            ),
            "error",
        )

    return render_template(
        "admin_login.html"
    )

@app.route(
    "/admin/forgot-password",
    methods=["GET", "POST"],
)
def admin_forgot_password():
    if get_current_admin_user() is not None:
        return redirect(
            url_for("admin_website_dashboard")
        )

    if request.method == "POST":
        validate_csrf_token()

        submitted_email = normalize_email(
            request.form.get("email", "")
        )

        ip_address = get_request_ip_address()

        connection = get_db_connection()

        allowed = password_reset_request_allowed(
            connection,
            submitted_email,
            ip_address,
        )

        record_password_reset_request(
            connection,
            submitted_email,
            ip_address,
        )

        admin_user = connection.execute(
            """
            SELECT *
            FROM admin_users
            WHERE email = ?
              AND is_active = 1
              AND account_status = 'active'
            """,
            (submitted_email,),
        ).fetchone()

        if allowed and admin_user is not None:
            raw_token = (
                create_admin_password_reset_token(
                    connection,
                    admin_user["id"],
                )
            )

            connection.commit()

            reset_url = url_for(
                "admin_reset_password",
                token=raw_token,
                _external=True,
                _scheme="https"
                if not app.debug
                else None,
            )

            try:
                send_admin_password_reset_email(
                    recipient_email=admin_user["email"],
                    first_name=admin_user["first_name"],
                    reset_url=reset_url,
                )

                write_audit_log(
                    action="password_reset_requested",
                    category="security",
                    description=(
                        "A password reset email "
                        f"was sent to {admin_user['email']}."
                    ),
                    admin_user_id=admin_user["id"],
                    entity_type="admin_user",
                    entity_id=admin_user["id"],
                )

            except (
                EmailConfigurationError,
                EmailDeliveryError,
            ):
                app.logger.exception(
                    "Unable to send administrator "
                    "password reset email."
                )

        else:
            connection.commit()

        connection.close()

        flash(
            (
                "If an active administrator account "
                "exists for that email address, a "
                "password reset link has been sent."
            ),
            "success",
        )

        return redirect(
            url_for("admin_forgot_password")
        )

    return render_template(
        "admin_forgot_password.html"
    )

@app.route(
    "/admin/reset-password/<token>",
    methods=["GET", "POST"],
)
def admin_reset_password(token):
    connection = get_db_connection()

    reset_record = (
        get_valid_admin_password_reset(
            connection,
            token,
        )
    )

    if reset_record is None:
        connection.close()

        flash(
            (
                "That password reset link is invalid "
                "or has expired. Please request a "
                "new password reset."
            ),
            "error",
        )

        return redirect(
            url_for(
                "admin_forgot_password"
            )
        )

    if request.method == "POST":
        validate_csrf_token()

        new_password = request.form.get(
            "password",
            "",
        )

        confirm_password = request.form.get(
            "confirm_password",
            "",
        )

        password_error = (
            validate_admin_password(
                new_password
            )
        )

        if password_error:
            connection.close()

            flash(
                password_error,
                "error",
            )

            return render_template(
                "admin_reset_password.html",
                token=token,
            )

        if new_password != confirm_password:
            connection.close()

            flash(
                (
                    "The passwords did not "
                    "match."
                ),
                "error",
            )

            return render_template(
                "admin_reset_password.html",
                token=token,
            )

        if check_password_hash(
            reset_record["password_hash"],
            new_password,
        ):
            connection.close()

            flash(
                (
                    "Your new password must be "
                    "different from your current "
                    "password."
                ),
                "error",
            )

            return render_template(
                "admin_reset_password.html",
                token=token,
            )

        now = current_timestamp()

        connection.execute(
            """
            UPDATE admin_users
            SET
                password_hash = ?,
                session_version =
                    session_version + 1,
                updated_at = ?
            WHERE id = ?
            """,
            (
                generate_password_hash(
                    new_password
                ),
                now,
                reset_record[
                    "admin_user_id"
                ],
            ),
        )

        connection.execute(
            """
            UPDATE admin_password_reset_tokens
            SET used_at = ?
            WHERE id = ?
            """,
            (
                now,
                reset_record["id"],
            ),
        )

        connection.execute(
            """
            UPDATE admin_password_reset_tokens
            SET invalidated_at = ?
            WHERE admin_user_id = ?
              AND id != ?
              AND used_at IS NULL
              AND invalidated_at IS NULL
            """,
            (
                now,
                reset_record[
                    "admin_user_id"
                ],
                reset_record["id"],
            ),
        )

        connection.commit()
        connection.close()

        session.clear()

        write_audit_log(
            action=(
                "password_reset_completed"
            ),
            category="security",
            description=(
                f'{reset_record["email"]} '
                "reset their administrator "
                "password."
            ),
            admin_user_id=reset_record[
                "admin_user_id"
            ],
            entity_type="admin_user",
            entity_id=reset_record[
                "admin_user_id"
            ],
        )

        try:
            send_admin_password_changed_email(
                recipient_email=(
                    reset_record["email"]
                ),
                first_name=(
                    reset_record["first_name"]
                ),
            )

        except (
            EmailConfigurationError,
            EmailDeliveryError,
        ):
            app.logger.exception(
                "Unable to send administrator "
                "password-change confirmation "
                "email."
            )

        flash(
            (
                "Your password has been changed. "
                "You can now sign in."
            ),
            "success",
        )

        return redirect(
            url_for("admin_login")
        )

    connection.close()

    return render_template(
        "admin_reset_password.html",
        token=token,
    )

@app.route("/admin/logout", methods=["POST"])
@admin_required
def admin_logout():
    validate_csrf_token()

    admin_user = get_current_admin_user()
    write_audit_log(
        action="logout",
        category="security",
        description=f'{admin_user["email"]} signed out.',
        admin_user_id=admin_user["id"],
        entity_type="admin_user",
        entity_id=admin_user["id"],
    )

    session.clear()
    flash("You have been signed out.", "success")

    return redirect(url_for("admin_login"))

@app.route("/admin/users")
@owner_required
def admin_users():
    current_admin = get_current_admin_user()

    connection = get_db_connection()

    admin_user_rows = connection.execute(
        """
        SELECT
            u.id,
            u.first_name,
            u.last_name,
            u.email,
            u.role,
            u.is_active,
            u.account_status,
            u.session_version,
            u.email_verified,
            u.last_login,
            u.created_at,
            u.updated_at,
            u.mfa_enabled,
            u.mfa_enrolled_at,
            u.mfa_reset_required,
            u.frozen_at,
            u.frozen_reason,
            u.disabled_at,
            u.disabled_reason,

            frozen_by_user.first_name
                AS frozen_by_first_name,
            frozen_by_user.last_name
                AS frozen_by_last_name,

            disabled_by_user.first_name
                AS disabled_by_first_name,
            disabled_by_user.last_name
                AS disabled_by_last_name

        FROM admin_users AS u

        LEFT JOIN admin_users AS frozen_by_user
            ON frozen_by_user.id = u.frozen_by

        LEFT JOIN admin_users AS disabled_by_user
            ON disabled_by_user.id = u.disabled_by

        ORDER BY
            CASE u.role
                WHEN 'owner' THEN 1
                WHEN 'administrator' THEN 2
                ELSE 3
            END,
            u.last_name COLLATE NOCASE,
            u.first_name COLLATE NOCASE
        """
    ).fetchall()

    pending_invitations = connection.execute(
        """
        SELECT
            admin_invitations.*,
            inviter.first_name
                AS inviter_first_name,
            inviter.last_name
                AS inviter_last_name
        FROM admin_invitations
        JOIN admin_users AS inviter
            ON inviter.id =
               admin_invitations.invited_by
        WHERE admin_invitations.used_at IS NULL
          AND admin_invitations.cancelled_at IS NULL
          AND admin_invitations.expires_at > ?
        ORDER BY admin_invitations.created_at DESC
        """,
        (current_timestamp(),),
    ).fetchall()

    connection.close()

    return render_template(
        "admin_users.html",
        admin_users=admin_user_rows,
        pending_invitations=pending_invitations,
        current_admin=current_admin,
    )

@app.route(
    "/admin/security/mfa/setup",
    methods=["GET", "POST"],
)
def admin_mfa_setup():
    fully_authenticated_user = (
        get_current_admin_user()
    )

    if fully_authenticated_user is not None:
        connection = get_db_connection()

        current_record = connection.execute(
            """
            SELECT *
            FROM admin_users
            WHERE id = ?
            """,
            (
                fully_authenticated_user["id"],
            ),
        ).fetchone()

        if (
            current_record
            and current_record["mfa_enabled"]
            and not current_record[
                "mfa_reset_required"
            ]
        ):
            connection.close()

            flash(
                (
                    "MFA is already enabled "
                    "for your account."
                ),
                "success",
            )

            return redirect(
                url_for("admin_users")
            )

        connection.close()

        session.clear()

        flash(
            (
                "Please enter your email and "
                "password to begin MFA enrollment."
            ),
            "error",
        )

        return redirect(
            url_for("admin_login")
        )

    pending_admin_user_id = session.get(
        "pending_admin_user_id"
    )

    pending_session_version = session.get(
        "pending_admin_session_version"
    )

    pending_started_at = session.get(
        "pending_admin_started_at"
    )

    pending_mfa_enrollment = session.get(
        "pending_mfa_enrollment"
    )

    if (
        not pending_admin_user_id
        or pending_session_version is None
        or not pending_started_at
        or not pending_mfa_enrollment
    ):
        clear_pending_mfa_login()

        session.pop(
            "pending_mfa_enrollment",
            None,
        )

        session.pop(
            "pending_mfa_secret",
            None,
        )

        flash(
            (
                "Please enter your email and "
                "password to begin MFA enrollment."
            ),
            "error",
        )

        return redirect(
            url_for("admin_login")
        )

    try:
        enrollment_started_at = (
            datetime.fromisoformat(
                pending_started_at
            )
        )

    except ValueError:
        clear_pending_mfa_login()

        session.pop(
            "pending_mfa_enrollment",
            None,
        )

        session.pop(
            "pending_mfa_secret",
            None,
        )

        flash(
            "Please sign in again.",
            "error",
        )

        return redirect(
            url_for("admin_login")
        )

    enrollment_expires_at = (
        enrollment_started_at
        + timedelta(
            minutes=MFA_CHALLENGE_MINUTES
        )
    )

    if datetime.now(UTC) >= enrollment_expires_at:
        clear_pending_mfa_login()

        session.pop(
            "pending_mfa_enrollment",
            None,
        )

        session.pop(
            "pending_mfa_secret",
            None,
        )

        flash(
            (
                "Your MFA enrollment session "
                "expired. Please sign in again."
            ),
            "error",
        )

        return redirect(
            url_for("admin_login")
        )

    connection = get_db_connection()

    admin_user = connection.execute(
        """
        SELECT *
        FROM admin_users
        WHERE id = ?
        """,
        (pending_admin_user_id,),
    ).fetchone()

    if (
        admin_user is None
        or not admin_user["is_active"]
        or admin_user["account_status"] != "active"
        or admin_user["session_version"]
            != pending_session_version
    ):
        connection.close()

        clear_pending_mfa_login()

        session.pop(
            "pending_mfa_enrollment",
            None,
        )

        session.pop(
            "pending_mfa_secret",
            None,
        )

        flash(
            (
                "Your sign-in session is no longer "
                "valid. Please sign in again."
            ),
            "error",
        )

        return redirect(
            url_for("admin_login")
        )

    pending_secret = session.get(
        "pending_mfa_secret"
    )

    if not pending_secret:
        pending_secret = (
            pyotp.random_base32()
        )

        session[
            "pending_mfa_secret"
        ] = pending_secret

    setup_data = create_mfa_setup_data(
        admin_user["email"],
        pending_secret,
    )

    if request.method == "POST":
        validate_csrf_token()

        submitted_code = request.form.get(
            "mfa_code",
            "",
        ).strip().replace(" ", "")

        if (
            len(submitted_code) != 6
            or not submitted_code.isdigit()
        ):
            connection.close()

            flash(
                (
                    "Enter the six-digit code "
                    "from your authenticator app."
                ),
                "error",
            )

            return render_template(
                "admin_mfa_setup.html",
                admin_user=admin_user,
                qr_code_data_uri=setup_data[
                    "qr_code_data_uri"
                ],
                manual_secret=pending_secret,
            )

        code_is_valid = pyotp.TOTP(
            pending_secret
        ).verify(
            submitted_code,
            valid_window=1,
        )

        if not code_is_valid:
            connection.close()

            write_audit_log(
                action="mfa_enrollment_failed",
                category="security",
                description=(
                    f'{admin_user["email"]} entered '
                    "an invalid MFA enrollment code."
                ),
                admin_user_id=admin_user["id"],
                entity_type="admin_user",
                entity_id=admin_user["id"],
            )

            flash(
                (
                    "That authenticator code was "
                    "not valid. Wait for a new "
                    "code and try again."
                ),
                "error",
            )

            return render_template(
                "admin_mfa_setup.html",
                admin_user=admin_user,
                qr_code_data_uri=setup_data[
                    "qr_code_data_uri"
                ],
                manual_secret=pending_secret,
            )

        now = current_timestamp()

        encrypted_secret = encrypt_mfa_secret(
            pending_secret
        )

        recovery_codes = (
            generate_mfa_recovery_codes()
        )

        connection.execute(
            """
            UPDATE admin_users
            SET
                mfa_enabled = 1,
                mfa_secret = ?,
                mfa_enrolled_at = ?,
                mfa_reset_required = 0,
                last_login = ?,
                updated_at = ?
            WHERE id = ?
            """,
            (
                encrypted_secret,
                now,
                now,
                now,
                admin_user["id"],
            ),
        )

        replace_mfa_recovery_codes(
            connection,
            admin_user["id"],
            recovery_codes,
        )

        connection.commit()
        connection.close()

        next_page = session.get(
            "pending_admin_next",
            "",
        )

        session.clear()

        session["admin_user_id"] = (
            admin_user["id"]
        )

        session[
            "admin_session_version"
        ] = admin_user["session_version"]

        session["csrf_token"] = (
            secrets.token_hex(32)
        )

        session[
            "new_mfa_recovery_codes"
        ] = recovery_codes

        if is_safe_admin_redirect(
            next_page
        ):
            session[
                "post_recovery_redirect"
            ] = next_page

        write_audit_log(
            action="mfa_enrollment_completed",
            category="security",
            description=(
                f'{admin_user["email"]} enabled '
                "authenticator-app MFA and "
                "received recovery codes."
            ),
            admin_user_id=admin_user["id"],
            entity_type="admin_user",
            entity_id=admin_user["id"],
        )

        write_audit_log(
            action="login_succeeded",
            category="security",
            description=(
                f'{admin_user["email"]} '
                "signed in after completing "
                "MFA enrollment."
            ),
            admin_user_id=admin_user["id"],
            entity_type="admin_user",
            entity_id=admin_user["id"],
        )

        return redirect(
            url_for(
                "admin_mfa_recovery_codes_show"
            )
        )

    connection.close()

    return render_template(
        "admin_mfa_setup.html",
        admin_user=admin_user,
        qr_code_data_uri=setup_data[
            "qr_code_data_uri"
        ],
        manual_secret=pending_secret,
    )

@app.route(
    "/admin/security/mfa/recovery-codes",
    methods=["GET", "POST"],
)
@admin_required
def admin_mfa_recovery_codes():
    admin_user = get_current_admin_user()

    connection = get_db_connection()

    current_record = connection.execute(
        """
        SELECT
            id,
            email,
            mfa_enabled,
            mfa_secret
        FROM admin_users
        WHERE id = ?
        """,
        (admin_user["id"],),
    ).fetchone()

    if (
        current_record is None
        or not current_record["mfa_enabled"]
        or not current_record["mfa_secret"]
    ):
        connection.close()

        flash(
            (
                "MFA must be enabled before "
                "recovery codes can be generated."
            ),
            "error",
        )

        return redirect(
            url_for("admin_users")
        )

    unused_code_count = connection.execute(
        """
        SELECT COUNT(*)
        FROM admin_mfa_recovery_codes
        WHERE admin_user_id = ?
          AND used_at IS NULL
        """,
        (admin_user["id"],),
    ).fetchone()[0]

    if request.method == "POST":
        validate_csrf_token()

        submitted_code = request.form.get(
            "mfa_code",
            "",
        ).strip().replace(" ", "")

        if (
            len(submitted_code) != 6
            or not submitted_code.isdigit()
        ):
            connection.close()

            flash(
                (
                    "Enter the six-digit code "
                    "from your authenticator app."
                ),
                "error",
            )

            return render_template(
                "admin_mfa_recovery_codes.html",
                unused_code_count=unused_code_count,
            )

        try:
            secret = decrypt_mfa_secret(
                current_record["mfa_secret"]
            )

        except RuntimeError:
            connection.close()

            app.logger.exception(
                "Unable to decrypt administrator "
                "MFA secret while generating "
                "recovery codes."
            )

            flash(
                (
                    "Recovery codes could not be "
                    "generated. Contact the system "
                    "owner."
                ),
                "error",
            )

            return redirect(
                url_for("admin_users")
            )

        code_is_valid = pyotp.TOTP(
            secret
        ).verify(
            submitted_code,
            valid_window=1,
        )

        if not code_is_valid:
            connection.close()

            write_audit_log(
                action=(
                    "mfa_recovery_codes_failed"
                ),
                category="security",
                description=(
                    f'{admin_user["email"]} entered '
                    "an invalid authenticator code "
                    "while generating recovery codes."
                ),
                admin_user_id=admin_user["id"],
                entity_type="admin_user",
                entity_id=admin_user["id"],
            )

            flash(
                (
                    "That authenticator code was "
                    "not accepted."
                ),
                "error",
            )

            return render_template(
                "admin_mfa_recovery_codes.html",
                unused_code_count=unused_code_count,
            )

        recovery_codes = (
            generate_mfa_recovery_codes()
        )

        replace_mfa_recovery_codes(
            connection,
            admin_user["id"],
            recovery_codes,
        )

        connection.commit()
        connection.close()

        session[
            "new_mfa_recovery_codes"
        ] = recovery_codes

        write_audit_log(
            action=(
                "mfa_recovery_codes_generated"
            ),
            category="security",
            description=(
                f'{admin_user["email"]} generated '
                "a new set of MFA recovery codes."
            ),
            admin_user_id=admin_user["id"],
            entity_type="admin_user",
            entity_id=admin_user["id"],
        )

        return redirect(
            url_for(
                "admin_mfa_recovery_codes_show"
            )
        )

    connection.close()

    return render_template(
        "admin_mfa_recovery_codes.html",
        unused_code_count=unused_code_count,
    )

@app.route(
    "/admin/security/mfa/recovery-codes/show"
)
@admin_required
def admin_mfa_recovery_codes_show():
    recovery_codes = session.pop(
        "new_mfa_recovery_codes",
        None,
    )

    if not recovery_codes:
        flash(
            (
                "Recovery codes can only be "
                "displayed immediately after "
                "they are generated."
            ),
            "error",
        )

        return redirect(
            url_for(
                "admin_mfa_recovery_codes"
            )
        )

    return render_template(
        "admin_mfa_recovery_codes_show.html",
        recovery_codes=recovery_codes,
    )

@app.route(
    "/admin/mfa-challenge",
    methods=["GET", "POST"],
)
def admin_mfa_challenge():
    if get_current_admin_user() is not None:
        return redirect(
            url_for("admin_website_dashboard")
        )

    pending_admin_user_id = session.get(
        "pending_admin_user_id"
    )

    pending_session_version = session.get(
        "pending_admin_session_version"
    )

    pending_started_at = session.get(
        "pending_admin_started_at"
    )

    if (
        not pending_admin_user_id
        or pending_session_version is None
        or not pending_started_at
    ):
        clear_pending_mfa_login()

        flash(
            "Please sign in to continue.",
            "error",
        )

        return redirect(
            url_for("admin_login")
        )

    try:
        challenge_started_at = (
            datetime.fromisoformat(
                pending_started_at
            )
        )

    except ValueError:
        clear_pending_mfa_login()

        flash(
            "Please sign in to continue.",
            "error",
        )

        return redirect(
            url_for("admin_login")
        )

    challenge_expires_at = (
        challenge_started_at
        + timedelta(
            minutes=MFA_CHALLENGE_MINUTES
        )
    )

    if datetime.now(UTC) >= challenge_expires_at:
        clear_pending_mfa_login()

        flash(
            (
                "Your sign-in verification expired. "
                "Please enter your email and password again."
            ),
            "error",
        )

        return redirect(
            url_for("admin_login")
        )

    connection = get_db_connection()

    admin_user = connection.execute(
        """
        SELECT *
        FROM admin_users
        WHERE id = ?
        """,
        (pending_admin_user_id,),
    ).fetchone()

    if (
        admin_user is None
        or not admin_user["is_active"]
        or admin_user["account_status"] != "active"
        or admin_user["session_version"]
            != pending_session_version
        or not admin_user["mfa_enabled"]
        or not admin_user["mfa_secret"]
    ):
        connection.close()

        clear_pending_mfa_login()

        flash(
            (
                "Your sign-in session is no longer "
                "valid. Please sign in again."
            ),
            "error",
        )

        return redirect(
            url_for("admin_login")
        )

    if request.method == "POST":
        validate_csrf_token()

        submitted_code = request.form.get(
            "mfa_code",
            "",
        ).strip()

        current_attempts = session.get(
            "pending_admin_attempts",
            0,
        )

        normalized_recovery_code = (
            normalize_mfa_recovery_code(
                submitted_code
            )
        )

        recovery_code_record = None

        if normalized_recovery_code:
            recovery_code_rows = connection.execute(
                """
                SELECT
                    id,
                    code_hash
                FROM admin_mfa_recovery_codes
                WHERE admin_user_id = ?
                  AND used_at IS NULL
                """,
                (
                    admin_user["id"],
                ),
            ).fetchall()

            for recovery_code_row in recovery_code_rows:
                if check_password_hash(
                    recovery_code_row["code_hash"],
                    normalized_recovery_code,
                ):
                    recovery_code_record = (
                        recovery_code_row
                    )
                    break

        authenticator_code = (
            submitted_code
            .replace(" ", "")
        )

        authenticator_code_is_valid = False

        if (
            len(authenticator_code) == 6
            and authenticator_code.isdigit()
        ):
            try:
                mfa_secret = decrypt_mfa_secret(
                    admin_user["mfa_secret"]
                )

            except RuntimeError:
                connection.close()

                clear_pending_mfa_login()

                app.logger.exception(
                    "Unable to decrypt administrator "
                    "MFA secret."
                )

                flash(
                    (
                        "Sign-in verification could not "
                        "be completed. Contact the "
                        "system owner."
                    ),
                    "error",
                )

                return redirect(
                    url_for("admin_login")
                )

            authenticator_code_is_valid = (
                pyotp.TOTP(
                    mfa_secret
                ).verify(
                    authenticator_code,
                    valid_window=1,
                )
            )

        code_is_valid = bool(
            authenticator_code_is_valid
            or recovery_code_record is not None
        )

        if not code_is_valid:
            current_attempts += 1

            session[
                "pending_admin_attempts"
            ] = current_attempts

            connection.close()

            write_audit_log(
                action="mfa_login_failed",
                category="security",
                description=(
                    f'{admin_user["email"]} entered '
                    "an invalid MFA or recovery code."
                ),
                admin_user_id=admin_user["id"],
                entity_type="admin_user",
                entity_id=admin_user["id"],
            )

            if (
                current_attempts
                >= MFA_CHALLENGE_MAX_ATTEMPTS
            ):
                clear_pending_mfa_login()

                flash(
                    (
                        "Sign-in verification failed. "
                        "Please enter your email and "
                        "password again."
                    ),
                    "error",
                )

                return redirect(
                    url_for("admin_login")
                )

            flash(
                (
                    "The verification code was "
                    "not accepted."
                ),
                "error",
            )

            return render_template(
                "admin_mfa_challenge.html"
            )

        now = current_timestamp()

        if recovery_code_record is not None:
            connection.execute(
                """
                UPDATE admin_mfa_recovery_codes
                SET used_at = ?
                WHERE id = ?
                """,
                (
                    now,
                    recovery_code_record["id"],
                ),
            )

        next_page = session.get(
            "pending_admin_next",
            "",
        )

        connection.execute(
            """
            UPDATE admin_users
            SET
                last_login = ?,
                updated_at = ?
            WHERE id = ?
            """,
            (
                now,
                now,
                admin_user["id"],
            ),
        )

        connection.commit()
        connection.close()

        session.clear()

        session["admin_user_id"] = (
            admin_user["id"]
        )

        session[
            "admin_session_version"
        ] = admin_user["session_version"]

        session["csrf_token"] = (
            secrets.token_hex(32)
        )

        if recovery_code_record is not None:
            write_audit_log(
                action="login_succeeded_recovery_code",
                category="security",
                description=(
                    f'{admin_user["email"]} '
                    "signed in with an MFA recovery code."
                ),
                admin_user_id=admin_user["id"],
                entity_type="admin_user",
                entity_id=admin_user["id"],
            )

            flash(
                (
                    "You are now signed in. "
                    "A one-time recovery code was used."
                ),
                "success",
            )

        else:
            write_audit_log(
                action="login_succeeded",
                category="security",
                description=(
                    f'{admin_user["email"]} '
                    "signed in with MFA."
                ),
                admin_user_id=admin_user["id"],
                entity_type="admin_user",
                entity_id=admin_user["id"],
            )

            flash(
                "You are now signed in.",
                "success",
            )

        if is_safe_admin_redirect(
            next_page
        ):
            return redirect(
                next_page
            )

        return redirect(
            url_for(
                "admin_website_dashboard"
            )
        )

    connection.close()

    return render_template(
        "admin_mfa_challenge.html"
    )

@app.route(
    "/admin/users/invite",
    methods=["POST"],
)
@owner_required
def admin_user_invite():
    validate_csrf_token()

    current_admin = get_current_admin_user()

    first_name = request.form.get(
        "first_name",
        "",
    ).strip()

    last_name = request.form.get(
        "last_name",
        "",
    ).strip()

    email = normalize_email(
        request.form.get(
            "email",
            "",
        )
    )

    role = request.form.get(
        "role",
        "",
    ).strip()

    allowed_roles = {
        "owner",
        "administrator",
        "editor",
    }

    if not first_name or not last_name:
        flash(
            "First name and last name are required.",
            "error",
        )
        return redirect(
            url_for("admin_users")
        )

    if not email or "@" not in email:
        flash(
            "Enter a valid email address.",
            "error",
        )
        return redirect(
            url_for("admin_users")
        )

    if role not in allowed_roles:
        flash(
            "Select a valid administrator role.",
            "error",
        )
        return redirect(
            url_for("admin_users")
        )

    connection = get_db_connection()

    existing_user = connection.execute(
        """
        SELECT id
        FROM admin_users
        WHERE email = ?
        """,
        (email,),
    ).fetchone()

    if existing_user is not None:
        connection.close()

        flash(
            (
                "An administrator account already "
                "exists for that email address."
            ),
            "error",
        )

        return redirect(
            url_for("admin_users")
        )

    now = datetime.now(UTC)

    now_text = now.isoformat(
        timespec="seconds"
    )

    expires_at = (
        now
        + timedelta(
            hours=ADMIN_INVITATION_HOURS
        )
    ).isoformat(
        timespec="seconds"
    )

    # Cancel any existing unused invitation
    # for the same email address.
    connection.execute(
        """
        UPDATE admin_invitations
        SET
            cancelled_at = ?,
            cancelled_by = ?
        WHERE email = ?
          AND used_at IS NULL
          AND cancelled_at IS NULL
        """,
        (
            now_text,
            current_admin["id"],
            email,
        ),
    )

    raw_token = create_admin_invitation_token()

    token_hash = hash_admin_invitation_token(
        raw_token
    )

    cursor = connection.execute(
        """
        INSERT INTO admin_invitations (
            first_name,
            last_name,
            email,
            role,
            token_hash,
            invited_by,
            created_at,
            expires_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            first_name,
            last_name,
            email,
            role,
            token_hash,
            current_admin["id"],
            now_text,
            expires_at,
        ),
    )

    invitation_id = cursor.lastrowid

    connection.commit()
    connection.close()

    invitation_url = url_for(
        "admin_accept_invitation",
        token=raw_token,
        _external=True,
        _scheme=(
            "https"
            if not app.debug
            else None
        ),
    )

    inviter_name = (
        f'{current_admin["first_name"]} '
        f'{current_admin["last_name"]}'
    ).strip()

    try:
        send_admin_invitation_email(
            recipient_email=email,
            first_name=first_name,
            inviter_name=inviter_name,
            invitation_url=invitation_url,
        )

    except (
        EmailConfigurationError,
        EmailDeliveryError,
    ):
        app.logger.exception(
            "Unable to send administrator invitation."
        )

        flash(
            (
                "The invitation was created, but "
                "the email could not be delivered."
            ),
            "error",
        )

        return redirect(
            url_for("admin_users")
        )

    write_audit_log(
        action="admin_invitation_sent",
        category="security",
        description=(
            f'{current_admin["email"]} invited '
            f'{email} as {role}.'
        ),
        admin_user_id=current_admin["id"],
        entity_type="admin_invitation",
        entity_id=invitation_id,
    )

    flash(
        (
            f"An administrator invitation was sent "
            f"to {email}."
        ),
        "success",
    )

    return redirect(
        url_for("admin_users")
    )

@app.route(
    "/admin/users/invitations/<int:invitation_id>/cancel",
    methods=["POST"],
)
@owner_required
def admin_invitation_cancel(invitation_id):
    validate_csrf_token()

    current_admin = get_current_admin_user()

    connection = get_db_connection()

    invitation = connection.execute(
        """
        SELECT *
        FROM admin_invitations
        WHERE id = ?
        """,
        (invitation_id,),
    ).fetchone()

    if invitation is None:
        connection.close()

        flash(
            "That invitation could not be found.",
            "error",
        )

        return redirect(
            url_for("admin_users")
        )

    if invitation["used_at"] is not None:
        connection.close()

        flash(
            (
                "A completed invitation cannot "
                "be cancelled."
            ),
            "error",
        )

        return redirect(
            url_for("admin_users")
        )

    if invitation["cancelled_at"] is not None:
        connection.close()

        flash(
            "That invitation is already cancelled.",
            "error",
        )

        return redirect(
            url_for("admin_users")
        )

    now = current_timestamp()

    connection.execute(
        """
        UPDATE admin_invitations
        SET
            cancelled_at = ?,
            cancelled_by = ?
        WHERE id = ?
        """,
        (
            now,
            current_admin["id"],
            invitation_id,
        ),
    )

    connection.commit()
    connection.close()

    write_audit_log(
        action="admin_invitation_cancelled",
        category="security",
        description=(
            f'{current_admin["email"]} cancelled '
            f'the invitation for {invitation["email"]}.'
        ),
        admin_user_id=current_admin["id"],
        entity_type="admin_invitation",
        entity_id=invitation_id,
    )

    flash(
        (
            f'The invitation for '
            f'{invitation["email"]} was cancelled.'
        ),
        "success",
    )

    return redirect(
        url_for("admin_users")
    )

@app.route(
    "/admin/users/invitations/<int:invitation_id>/resend",
    methods=["POST"],
)
@owner_required
def admin_invitation_resend(invitation_id):
    validate_csrf_token()

    current_admin = get_current_admin_user()

    connection = get_db_connection()

    invitation = connection.execute(
        """
        SELECT *
        FROM admin_invitations
        WHERE id = ?
        """,
        (invitation_id,),
    ).fetchone()

    if invitation is None:
        connection.close()

        flash(
            "That invitation could not be found.",
            "error",
        )

        return redirect(
            url_for("admin_users")
        )

    if invitation["used_at"] is not None:
        connection.close()

        flash(
            (
                "A completed invitation cannot "
                "be resent."
            ),
            "error",
        )

        return redirect(
            url_for("admin_users")
        )

    existing_user = connection.execute(
        """
        SELECT id
        FROM admin_users
        WHERE email = ?
        """,
        (invitation["email"],),
    ).fetchone()

    if existing_user is not None:
        connection.close()

        flash(
            (
                "An administrator account now "
                "exists for that email address."
            ),
            "error",
        )

        return redirect(
            url_for("admin_users")
        )

    now = datetime.now(UTC)

    now_text = now.isoformat(
        timespec="seconds"
    )

    expires_at = (
        now
        + timedelta(
            hours=ADMIN_INVITATION_HOURS
        )
    ).isoformat(
        timespec="seconds"
    )

    raw_token = create_admin_invitation_token()

    token_hash = hash_admin_invitation_token(
        raw_token
    )

    connection.execute(
        """
        UPDATE admin_invitations
        SET
            token_hash = ?,
            created_at = ?,
            expires_at = ?,
            cancelled_at = NULL,
            cancelled_by = NULL
        WHERE id = ?
        """,
        (
            token_hash,
            now_text,
            expires_at,
            invitation_id,
        ),
    )

    connection.commit()
    connection.close()

    invitation_url = url_for(
        "admin_accept_invitation",
        token=raw_token,
        _external=True,
        _scheme=(
            "https"
            if not app.debug
            else None
        ),
    )

    inviter_name = (
        f'{current_admin["first_name"]} '
        f'{current_admin["last_name"]}'
    ).strip()

    try:
        send_admin_invitation_email(
            recipient_email=invitation["email"],
            first_name=invitation["first_name"],
            inviter_name=inviter_name,
            invitation_url=invitation_url,
        )

    except (
        EmailConfigurationError,
        EmailDeliveryError,
    ):
        app.logger.exception(
            "Unable to resend administrator invitation."
        )

        flash(
            (
                "The invitation was refreshed, but "
                "the email could not be delivered."
            ),
            "error",
        )

        return redirect(
            url_for("admin_users")
        )

    write_audit_log(
        action="admin_invitation_resent",
        category="security",
        description=(
            f'{current_admin["email"]} resent '
            f'the invitation for '
            f'{invitation["email"]}.'
        ),
        admin_user_id=current_admin["id"],
        entity_type="admin_invitation",
        entity_id=invitation_id,
    )

    flash(
        (
            f'The invitation for '
            f'{invitation["email"]} was resent.'
        ),
        "success",
    )

    return redirect(
        url_for("admin_users")
    )

@app.route(
    "/admin/invitation/<token>",
    methods=["GET", "POST"],
)
def admin_accept_invitation(token):
    if get_current_admin_user() is not None:
        return redirect(
            url_for("admin_website_dashboard")
        )

    connection = get_db_connection()

    invitation = get_valid_admin_invitation(
        connection,
        token,
    )

    if invitation is None:
        connection.close()

        flash(
            (
                "That administrator invitation is "
                "invalid, expired, or has already "
                "been used."
            ),
            "error",
        )

        return redirect(
            url_for("admin_login")
        )

    existing_user = connection.execute(
        """
        SELECT id
        FROM admin_users
        WHERE email = ?
        """,
        (invitation["email"],),
    ).fetchone()

    if existing_user is not None:
        connection.close()

        flash(
            (
                "An administrator account already "
                "exists for that email address."
            ),
            "error",
        )

        return redirect(
            url_for("admin_login")
        )

    if request.method == "POST":
        validate_csrf_token()

        password = request.form.get(
            "password",
            "",
        )

        confirm_password = request.form.get(
            "confirm_password",
            "",
        )

        password_error = validate_admin_password(
            password
        )

        if password_error:
            connection.close()

            flash(
                password_error,
                "error",
            )

            return render_template(
                "admin_accept_invitation.html",
                invitation=invitation,
                token=token,
            )

        if password != confirm_password:
            connection.close()

            flash(
                "The passwords did not match.",
                "error",
            )

            return render_template(
                "admin_accept_invitation.html",
                invitation=invitation,
                token=token,
            )

        now = current_timestamp()

        cursor = connection.execute(
            """
            INSERT INTO admin_users (
                first_name,
                last_name,
                email,
                password_hash,
                role,
                is_active,
                account_status,
                session_version,
                email_verified,
                created_at,
                updated_at,
                created_by
            )
            VALUES (
                ?, ?, ?, ?, ?,
                1,
                'active',
                1,
                1,
                ?, ?, ?
            )
            """,
            (
                invitation["first_name"],
                invitation["last_name"],
                invitation["email"],
                generate_password_hash(
                    password
                ),
                invitation["role"],
                now,
                now,
                invitation["invited_by"],
            ),
        )

        new_admin_user_id = cursor.lastrowid

        connection.execute(
            """
            UPDATE admin_invitations
            SET used_at = ?
            WHERE id = ?
            """,
            (
                now,
                invitation["id"],
            ),
        )

        # Any other outstanding invitation
        # for this email is now invalid.
        connection.execute(
            """
            UPDATE admin_invitations
            SET
                cancelled_at = ?,
                cancelled_by = ?
            WHERE email = ?
              AND id != ?
              AND used_at IS NULL
              AND cancelled_at IS NULL
            """,
            (
                now,
                invitation["invited_by"],
                invitation["email"],
                invitation["id"],
            ),
        )

        connection.commit()
        connection.close()

        write_audit_log(
            action="admin_invitation_completed",
            category="security",
            description=(
                f'{invitation["email"]} completed '
                "their administrator invitation."
            ),
            admin_user_id=new_admin_user_id,
            entity_type="admin_user",
            entity_id=new_admin_user_id,
        )

        flash(
            (
                "Your administrator account has "
                "been created. You can now sign in."
            ),
            "success",
        )

        return redirect(
            url_for("admin_login")
        )

    connection.close()

    return render_template(
        "admin_accept_invitation.html",
        invitation=invitation,
        token=token,
    )

@app.route(
    "/admin/users/<int:admin_user_id>/freeze",
    methods=["POST"],
)
@owner_required
def admin_user_freeze(admin_user_id):
    validate_csrf_token()

    current_admin = get_current_admin_user()

    freeze_reason = request.form.get(
        "freeze_reason",
        "",
    ).strip()

    if not freeze_reason:
        flash(
            "A reason is required to freeze an account.",
            "error",
        )
        return redirect(
            url_for("admin_users")
        )

    if admin_user_id == current_admin["id"]:
        flash(
            "You cannot freeze your own owner account.",
            "error",
        )
        return redirect(
            url_for("admin_users")
        )

    connection = get_db_connection()

    target_user = connection.execute(
        """
        SELECT *
        FROM admin_users
        WHERE id = ?
        """,
        (admin_user_id,),
    ).fetchone()

    if target_user is None:
        connection.close()

        flash(
            "That administrator account could not be found.",
            "error",
        )
        return redirect(
            url_for("admin_users")
        )

    if target_user["account_status"] == "frozen":
        connection.close()

        flash(
            "That administrator account is already frozen.",
            "error",
        )
        return redirect(
            url_for("admin_users")
        )

    if target_user["account_status"] == "disabled":
        connection.close()

        flash(
            (
                "A disabled account cannot be frozen. "
                "Reactivate it first if needed."
            ),
            "error",
        )
        return redirect(
            url_for("admin_users")
        )

    if target_user["role"] == "owner":
        active_owner_count = connection.execute(
            """
            SELECT COUNT(*)
            FROM admin_users
            WHERE role = 'owner'
              AND is_active = 1
              AND account_status = 'active'
            """
        ).fetchone()[0]

        if active_owner_count <= 1:
            connection.close()

            flash(
                (
                    "The final active owner account "
                    "cannot be frozen."
                ),
                "error",
            )
            return redirect(
                url_for("admin_users")
            )

    now = current_timestamp()

    connection.execute(
        """
        UPDATE admin_users
        SET
            account_status = 'frozen',
            frozen_at = ?,
            frozen_reason = ?,
            frozen_by = ?,
            session_version = session_version + 1,
            updated_at = ?
        WHERE id = ?
        """,
        (
            now,
            freeze_reason,
            current_admin["id"],
            now,
            target_user["id"],
        ),
    )

    invalidate_admin_reset_tokens(
        connection,
        target_user["id"],
        now,
    )

    connection.commit()
    connection.close()

    write_audit_log(
        action="admin_account_frozen",
        category="security",
        description=(
            f'{target_user["email"]} was frozen by '
            f'{current_admin["email"]}. '
            f"Reason: {freeze_reason}"
        ),
        admin_user_id=current_admin["id"],
        entity_type="admin_user",
        entity_id=target_user["id"],
    )

    flash(
        (
            f'{target_user["first_name"]} '
            f'{target_user["last_name"]} has been frozen.'
        ),
        "success",
    )

    return redirect(
        url_for("admin_users")
    )

@app.route(
    "/admin/users/<int:admin_user_id>/restore",
    methods=["POST"],
)
@owner_required
def admin_user_restore(admin_user_id):
    validate_csrf_token()

    current_admin = get_current_admin_user()

    connection = get_db_connection()

    target_user = connection.execute(
        """
        SELECT *
        FROM admin_users
        WHERE id = ?
        """,
        (admin_user_id,),
    ).fetchone()

    if target_user is None:
        connection.close()

        flash(
            "That administrator account could not be found.",
            "error",
        )
        return redirect(
            url_for("admin_users")
        )

    if target_user["account_status"] != "frozen":
        connection.close()

        flash(
            "Only a frozen account can be restored.",
            "error",
        )
        return redirect(
            url_for("admin_users")
        )

    now = current_timestamp()

    connection.execute(
        """
        UPDATE admin_users
        SET
            account_status = 'active',
            is_active = 1,
            frozen_at = NULL,
            frozen_reason = NULL,
            frozen_by = NULL,
            session_version = session_version + 1,
            updated_at = ?
        WHERE id = ?
        """,
        (
            now,
            target_user["id"],
        ),
    )

    connection.commit()
    connection.close()

    write_audit_log(
        action="admin_account_restored",
        category="security",
        description=(
            f'{target_user["email"]} was restored by '
            f'{current_admin["email"]}.'
        ),
        admin_user_id=current_admin["id"],
        entity_type="admin_user",
        entity_id=target_user["id"],
    )

    flash(
        (
            f'{target_user["first_name"]} '
            f'{target_user["last_name"]} has been restored.'
        ),
        "success",
    )

    return redirect(
        url_for("admin_users")
    )

@app.route(
    "/admin/users/<int:admin_user_id>/disable",
    methods=["POST"],
)
@owner_required
def admin_user_disable(admin_user_id):
    validate_csrf_token()

    current_admin = get_current_admin_user()

    disable_reason = request.form.get(
        "disable_reason",
        "",
    ).strip()

    if not disable_reason:
        flash(
            "A reason is required to disable an account.",
            "error",
        )
        return redirect(
            url_for("admin_users")
        )

    if admin_user_id == current_admin["id"]:
        flash(
            "You cannot disable your own owner account.",
            "error",
        )
        return redirect(
            url_for("admin_users")
        )

    connection = get_db_connection()

    target_user = connection.execute(
        """
        SELECT *
        FROM admin_users
        WHERE id = ?
        """,
        (admin_user_id,),
    ).fetchone()

    if target_user is None:
        connection.close()

        flash(
            "That administrator account could not be found.",
            "error",
        )
        return redirect(
            url_for("admin_users")
        )

    if target_user["account_status"] == "disabled":
        connection.close()

        flash(
            "That administrator account is already disabled.",
            "error",
        )
        return redirect(
            url_for("admin_users")
        )

    if target_user["role"] == "owner":
        active_owner_count = connection.execute(
            """
            SELECT COUNT(*)
            FROM admin_users
            WHERE role = 'owner'
              AND is_active = 1
              AND account_status = 'active'
            """
        ).fetchone()[0]

        if (
            target_user["account_status"] == "active"
            and active_owner_count <= 1
        ):
            connection.close()

            flash(
                (
                    "The final active owner account "
                    "cannot be disabled."
                ),
                "error",
            )
            return redirect(
                url_for("admin_users")
            )

    now = current_timestamp()

    connection.execute(
        """
        UPDATE admin_users
        SET
            account_status = 'disabled',
            is_active = 0,
            disabled_at = ?,
            disabled_reason = ?,
            disabled_by = ?,
            frozen_at = NULL,
            frozen_reason = NULL,
            frozen_by = NULL,
            session_version = session_version + 1,
            updated_at = ?
        WHERE id = ?
        """,
        (
            now,
            disable_reason,
            current_admin["id"],
            now,
            target_user["id"],
        ),
    )

    invalidate_admin_reset_tokens(
        connection,
        target_user["id"],
        now,
    )

    connection.commit()
    connection.close()

    write_audit_log(
        action="admin_account_disabled",
        category="security",
        description=(
            f'{target_user["email"]} was disabled by '
            f'{current_admin["email"]}. '
            f"Reason: {disable_reason}"
        ),
        admin_user_id=current_admin["id"],
        entity_type="admin_user",
        entity_id=target_user["id"],
    )

    flash(
        (
            f'{target_user["first_name"]} '
            f'{target_user["last_name"]} has been disabled.'
        ),
        "success",
    )

    return redirect(
        url_for("admin_users")
    )

@app.route(
    "/admin/users/<int:admin_user_id>/reactivate",
    methods=["POST"],
)
@owner_required
def admin_user_reactivate(admin_user_id):
    validate_csrf_token()

    current_admin = get_current_admin_user()

    connection = get_db_connection()

    target_user = connection.execute(
        """
        SELECT *
        FROM admin_users
        WHERE id = ?
        """,
        (admin_user_id,),
    ).fetchone()

    if target_user is None:
        connection.close()

        flash(
            "That administrator account could not be found.",
            "error",
        )
        return redirect(
            url_for("admin_users")
        )

    if target_user["account_status"] != "disabled":
        connection.close()

        flash(
            "Only a disabled account can be reactivated.",
            "error",
        )
        return redirect(
            url_for("admin_users")
        )

    now = current_timestamp()

    connection.execute(
        """
        UPDATE admin_users
        SET
            account_status = 'active',
            is_active = 1,
            disabled_at = NULL,
            disabled_reason = NULL,
            disabled_by = NULL,
            session_version = session_version + 1,
            updated_at = ?
        WHERE id = ?
        """,
        (
            now,
            target_user["id"],
        ),
    )

    connection.commit()
    connection.close()

    write_audit_log(
        action="admin_account_reactivated",
        category="security",
        description=(
            f'{target_user["email"]} was reactivated by '
            f'{current_admin["email"]}.'
        ),
        admin_user_id=current_admin["id"],
        entity_type="admin_user",
        entity_id=target_user["id"],
    )

    flash(
        (
            f'{target_user["first_name"]} '
            f'{target_user["last_name"]} has been reactivated.'
        ),
        "success",
    )

    return redirect(
        url_for("admin_users")
    )

@app.route(
    "/admin/users/<int:admin_user_id>/reset-mfa",
    methods=["POST"],
)
@owner_required
def admin_user_reset_mfa(admin_user_id):
    validate_csrf_token()

    current_admin = get_current_admin_user()

    if admin_user_id == current_admin["id"]:
        flash(
            (
                "You cannot reset MFA for your own "
                "Owner account from this screen."
            ),
            "error",
        )

        return redirect(
            url_for("admin_users")
        )

    connection = get_db_connection()

    target_user = connection.execute(
        """
        SELECT *
        FROM admin_users
        WHERE id = ?
        """,
        (admin_user_id,),
    ).fetchone()

    if target_user is None:
        connection.close()

        flash(
            "That administrator account could not be found.",
            "error",
        )

        return redirect(
            url_for("admin_users")
        )

    if target_user["account_status"] != "active":
        connection.close()

        flash(
            (
                "MFA can only be reset for an "
                "active administrator account."
            ),
            "error",
        )

        return redirect(
            url_for("admin_users")
        )

    now = current_timestamp()

    connection.execute(
        """
        UPDATE admin_users
        SET
            mfa_enabled = 0,
            mfa_secret = NULL,
            mfa_enrolled_at = NULL,
            mfa_reset_required = 1,
            session_version = session_version + 1,
            updated_at = ?
        WHERE id = ?
        """,
        (
            now,
            target_user["id"],
        ),
    )

    connection.execute(
        """
        DELETE FROM admin_mfa_recovery_codes
        WHERE admin_user_id = ?
        """,
        (target_user["id"],),
    )

    connection.commit()
    connection.close()

    write_audit_log(
        action="admin_mfa_reset",
        category="security",
        description=(
            f'{current_admin["email"]} reset MFA for '
            f'{target_user["email"]}.'
        ),
        admin_user_id=current_admin["id"],
        entity_type="admin_user",
        entity_id=target_user["id"],
    )

    flash(
        (
            f'MFA was reset for '
            f'{target_user["first_name"]} '
            f'{target_user["last_name"]}. '
            "They must enroll again before MFA "
            "can protect the account."
        ),
        "success",
    )

    return redirect(
        url_for("admin_users")
    )

# =========================================================
# WEBSITE ADMINISTRATION
# =========================================================

@app.route("/admin/timesheets")
@admin_required
def admin_timesheets():
    requested_week = (
        request.args.get(
            "week",
            "",
        ).strip()
    )

    if requested_week:
        try:
            selected_date = datetime.strptime(
                requested_week,
                "%Y-%m-%d",
            ).date()

        except ValueError:
            flash(
                "The selected timesheet week was invalid.",
                "error",
            )

            selected_date = (
                datetime.now().date()
            )

    else:
        selected_date = (
            datetime.now().date()
        )

    week_start, week_end = (
        get_work_week_bounds(
            selected_date.strftime(
                "%Y-%m-%d"
            )
        )
    )

    week_start_date = (
        datetime.strptime(
            week_start,
            "%Y-%m-%d",
        ).date()
    )

    week_end_date = (
        datetime.strptime(
            week_end,
            "%Y-%m-%d",
        ).date()
    )

    previous_week_start = (
        week_start_date
        - timedelta(days=7)
    ).strftime(
        "%Y-%m-%d"
    )

    next_week_start = (
        week_start_date
        + timedelta(days=7)
    ).strftime(
        "%Y-%m-%d"
    )

    current_week_start = (
        get_work_week_bounds(
            datetime.now().strftime(
                "%Y-%m-%d"
            )
        )[0]
    )

    days = []

    for day_offset in range(7):
        day_date = (
            week_start_date
            + timedelta(
                days=day_offset
            )
        )

        days.append(
            {
                "date": (
                    day_date.strftime(
                        "%Y-%m-%d"
                    )
                ),
                "weekday": (
                    day_date.strftime(
                        "%a"
                    )
                ),
                "display": (
                    f"{day_date.month}/"
                    f"{day_date.day}"
                ),
            }
        )

    connection = get_db_connection()

    workers_with_entries = (
        connection.execute(
            """
            SELECT DISTINCT
                personnel_id

            FROM work_order_time_entries

            WHERE work_date >= ?
              AND work_date <= ?
            """,
            (
                week_start,
                week_end,
            ),
        ).fetchall()
    )

    for worker in workers_with_entries:
        refresh_personnel_week_time_classification(
            connection,
            worker["personnel_id"],
            week_start,
        )

    if workers_with_entries:
        connection.commit()

    personnel_rows = connection.execute(
        """
        SELECT
            company_personnel.id,
            company_personnel.first_name,
            company_personnel.last_name,
            company_personnel.job_title,
            company_personnel.worker_type,
            company_personnel.pay_type,
            company_personnel.is_time_worker,
            company_personnel.is_active

        FROM company_personnel

        WHERE (
            company_personnel.is_active = 1
            AND company_personnel.is_time_worker = 1
        )
        OR EXISTS (
            SELECT 1
            FROM work_order_time_entries

            WHERE
                work_order_time_entries.personnel_id =
                    company_personnel.id
                AND work_order_time_entries.work_date >= ?
                AND work_order_time_entries.work_date <= ?
        )

        ORDER BY
            company_personnel.last_name
                COLLATE NOCASE,
            company_personnel.first_name
                COLLATE NOCASE,
            company_personnel.id
        """,
        (
            week_start,
            week_end,
        ),
    ).fetchall()

    time_entries = connection.execute(
        """
        SELECT
            work_order_time_entries.id,
            work_order_time_entries.work_order_id,
            work_order_time_entries.personnel_id,
            work_order_time_entries.work_date,
            work_order_time_entries.time_in,
            work_order_time_entries.time_out,
            work_order_time_entries.total_hours,
            work_order_time_entries.straight_time_hours,
            work_order_time_entries.overtime_hours,
            work_order_time_entries.double_time_hours,
            work_order_time_entries.is_double_time,
            work_order_time_entries.notes,

            work_orders.work_order_number,

            customers.display_name
                AS customer_display_name,

            customers.commercial_name
                AS customer_commercial_name

        FROM work_order_time_entries

        JOIN work_orders
            ON work_orders.id =
                work_order_time_entries.work_order_id

        JOIN customers
            ON customers.id =
                work_orders.customer_id

        WHERE
            work_order_time_entries.work_date >= ?
            AND work_order_time_entries.work_date <= ?

        ORDER BY
            work_order_time_entries.personnel_id,
            work_order_time_entries.work_date,
            COALESCE(
                work_order_time_entries.time_in,
                ''
            ),
            work_order_time_entries.id
        """,
        (
            week_start,
            week_end,
        ),
    ).fetchall()

    connection.close()

    personnel_timesheets = []

    personnel_by_id = {}

    for person in personnel_rows:
        daily_hours = {}

        for day in days:
            daily_hours[
                day["date"]
            ] = {
                "st": 0.0,
                "ot": 0.0,
                "dt": 0.0,
            }

        personnel_timesheet = {
            "id": person["id"],
            "first_name": (
                person["first_name"]
            ),
            "last_name": (
                person["last_name"]
            ),
            "job_title": (
                person["job_title"]
            ),
            "is_active": (
                person["is_active"]
            ),
            "daily": daily_hours,
            "straight_time_hours": 0.0,
            "overtime_hours": 0.0,
            "double_time_hours": 0.0,
            "total_hours": 0.0,
            "has_double_time": False,
            "work_orders_by_id": {},
        }

        personnel_timesheets.append(
            personnel_timesheet
        )

        personnel_by_id[
            person["id"]
        ] = personnel_timesheet

    for entry in time_entries:
        personnel_timesheet = (
            personnel_by_id.get(
                entry["personnel_id"]
            )
        )

        if personnel_timesheet is None:
            continue

        straight_time_hours = float(
            entry[
                "straight_time_hours"
            ]
            or 0
        )

        overtime_hours = float(
            entry[
                "overtime_hours"
            ]
            or 0
        )

        double_time_hours = float(
            entry[
                "double_time_hours"
            ]
            or 0
        )

        day_hours = (
            personnel_timesheet[
                "daily"
            ][
                entry["work_date"]
            ]
        )

        day_hours["st"] += (
            straight_time_hours
        )

        day_hours["ot"] += (
            overtime_hours
        )

        day_hours["dt"] += (
            double_time_hours
        )

        personnel_timesheet[
            "straight_time_hours"
        ] += straight_time_hours

        personnel_timesheet[
            "overtime_hours"
        ] += overtime_hours

        personnel_timesheet[
            "double_time_hours"
        ] += double_time_hours

        personnel_timesheet[
            "total_hours"
        ] += float(
            entry["total_hours"]
            or 0
        )

        if double_time_hours > 0:
            personnel_timesheet[
                "has_double_time"
            ] = True

        work_order_id = (
            entry["work_order_id"]
        )

        work_orders_by_id = (
            personnel_timesheet[
                "work_orders_by_id"
            ]
        )

        if (
            work_order_id
            not in work_orders_by_id
        ):
            customer_name = (
                entry[
                    "customer_display_name"
                ]
                or entry[
                    "customer_commercial_name"
                ]
                or "Unnamed Customer"
            )

            work_orders_by_id[
                work_order_id
            ] = {
                "id": work_order_id,
                "number": (
                    entry[
                        "work_order_number"
                    ]
                ),
                "formatted_number": (
                    format_work_order_number(
                        entry[
                            "work_order_number"
                        ]
                    )
                ),
                "customer_name": (
                    customer_name
                ),
                "days": {},
            }

        work_order = (
            work_orders_by_id[
                work_order_id
            ]
        )

        if (
            entry["work_date"]
            not in work_order["days"]
        ):
            work_order["days"][
                entry["work_date"]
            ] = {
                "date": (
                    entry["work_date"]
                ),
                "st": 0.0,
                "ot": 0.0,
                "dt": 0.0,
            }

        work_order_day = (
            work_order["days"][
                entry["work_date"]
            ]
        )

        work_order_day["st"] += (
            straight_time_hours
        )

        work_order_day["ot"] += (
            overtime_hours
        )

        work_order_day["dt"] += (
            double_time_hours
        )

    for personnel_timesheet in (
        personnel_timesheets
    ):
        work_orders = sorted(
            personnel_timesheet[
                "work_orders_by_id"
            ].values(),
            key=lambda work_order: (
                work_order["number"]
            ),
        )

        for work_order in work_orders:
            work_order_days = []

            for day in days:
                work_order_day = (
                    work_order[
                        "days"
                    ].get(
                        day["date"]
                    )
                )

                if work_order_day is None:
                    continue

                work_order_day[
                    "weekday"
                ] = day["weekday"]

                work_order_day[
                    "display"
                ] = day["display"]

                work_order_days.append(
                    work_order_day
                )

            work_order[
                "day_entries"
            ] = work_order_days

        personnel_timesheet[
            "work_orders"
        ] = work_orders

        del personnel_timesheet[
            "work_orders_by_id"
        ]

    company_summary = {
        "straight_time_hours": sum(
            person[
                "straight_time_hours"
            ]
            for person
            in personnel_timesheets
        ),
        "overtime_hours": sum(
            person[
                "overtime_hours"
            ]
            for person
            in personnel_timesheets
        ),
        "double_time_hours": sum(
            person[
                "double_time_hours"
            ]
            for person
            in personnel_timesheets
        ),
        "total_hours": sum(
            person[
                "total_hours"
            ]
            for person
            in personnel_timesheets
        ),
    }

    week_label = (
        f"{week_start_date.strftime('%b')} "
        f"{week_start_date.day}, "
        f"{week_start_date.year}"
        " – "
        f"{week_end_date.strftime('%b')} "
        f"{week_end_date.day}, "
        f"{week_end_date.year}"
    )

    return render_template(
        "admin_timesheets.html",
        personnel_timesheets=(
            personnel_timesheets
        ),
        days=days,
        week_start=week_start,
        week_end=week_end,
        week_label=week_label,
        previous_week_start=(
            previous_week_start
        ),
        next_week_start=(
            next_week_start
        ),
        current_week_start=(
            current_week_start
        ),
        company_summary=(
            company_summary
        ),
    )

@app.route("/admin/personnel")
@admin_required
def admin_personnel():
    connection = get_db_connection()

    personnel_rows = connection.execute(
        """
        SELECT
            id,
            first_name,
            last_name,
            job_title,
            email,
            phone,
            worker_type,
            pay_type,
            hourly_rate,
            is_salesperson,
            is_time_worker,
            is_active,
            admin_user_id,
            created_at,
            updated_at
        FROM company_personnel
        ORDER BY
            is_active DESC,
            last_name COLLATE NOCASE,
            first_name COLLATE NOCASE
        """
    ).fetchall()

    active_personnel_count = sum(
        1
        for person in personnel_rows
        if person["is_active"]
    )

    salesperson_count = sum(
        1
        for person in personnel_rows
        if person["is_active"]
        and person["is_salesperson"]
    )

    connection.close()

    return render_template(
        "admin_personnel.html",
        personnel=personnel_rows,
        personnel_count=len(personnel_rows),
        active_personnel_count=active_personnel_count,
        salesperson_count=salesperson_count,
    )

@app.route(
    "/admin/personnel/new",
    methods=["GET", "POST"],
)
@admin_required
def admin_personnel_new():
    if request.method == "POST":
        validate_csrf_token()

        first_name = (
            request.form.get(
                "first_name",
                ""
            ).strip()
        )

        last_name = (
            request.form.get(
                "last_name",
                ""
            ).strip()
        )

        job_title = (
            request.form.get(
                "job_title",
                ""
            ).strip()
        )

        email = normalize_email(
            request.form.get(
                "email",
                ""
            )
        )

        phone = (
            request.form.get(
                "phone",
                ""
            ).strip()
        )

        worker_type = (
            request.form.get(
                "worker_type",
                "employee",
            ).strip()
        )

        pay_type = (
            request.form.get(
                "pay_type",
                "hourly",
            ).strip()
        )

        hourly_rate_text = (
            request.form.get(
                "hourly_rate",
                "",
            ).strip()
        )

        is_salesperson = (
            1
            if request.form.get(
                "is_salesperson"
            )
            else 0
        )

        is_time_worker = (
            1
            if request.form.get(
                "is_time_worker"
            )
            else 0
        )

        errors = []

        if worker_type not in {
            "employee",
            "1099_contractor",
        }:
            errors.append(
                "Select a valid Worker Type."
            )

        if pay_type not in {
            "hourly",
            "salary",
        }:
            errors.append(
                "Select a valid Pay Type."
            )

        hourly_rate = None

        if hourly_rate_text:
            try:
                hourly_rate = float(
                    hourly_rate_text
                )

                if hourly_rate < 0:
                    errors.append(
                        "Hourly Rate cannot be negative."
                    )

            except ValueError:
                errors.append(
                    "Enter a valid Hourly Rate."
                )

        if pay_type == "salary":
            hourly_rate = None

        if not first_name:
            errors.append(
                "First name is required."
            )

        if not last_name:
            errors.append(
                "Last name is required."
            )

        if errors:
            for error in errors:
                flash(
                    error,
                    "error",
                )

            return render_template(
                "admin_personnel_new.html"
            )

        now = current_timestamp()

        connection = get_db_connection()
        cursor = connection.cursor()

        cursor.execute(
            """
            INSERT INTO company_personnel (
                first_name,
                last_name,
                job_title,
                email,
                phone,
                worker_type,
                pay_type,
                hourly_rate,
                is_salesperson,
                is_time_worker,
                is_active,
                created_at,
                updated_at
            )
            VALUES (
                ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?
            )
            """,
            (
                first_name,
                last_name,
                job_title or None,
                email or None,
                phone or None,
                worker_type,
                pay_type,
                hourly_rate,
                is_salesperson,
                is_time_worker,
                now,
                now,
            ),
        )

        personnel_id = cursor.lastrowid

        connection.commit()
        connection.close()

        write_audit_log(
            action="personnel_created",
            category="company",
            description=(
                f"Personnel record created: "
                f"{first_name} {last_name}."
            ),
            entity_type="company_personnel",
            entity_id=personnel_id,
        )

        flash(
            (
                f"{first_name} {last_name} "
                "was added successfully."
            ),
            "success",
        )

        return redirect(
            url_for("admin_personnel")
        )

    return render_template(
        "admin_personnel_new.html"
    )

@app.route(
    "/admin/personnel/<int:personnel_id>/edit",
    methods=["GET", "POST"],
)
@admin_required
def admin_personnel_edit(personnel_id):
    connection = get_db_connection()

    person = connection.execute(
        """
        SELECT *
        FROM company_personnel
        WHERE id = ?
        """,
        (personnel_id,),
    ).fetchone()

    if person is None:
        connection.close()

        flash(
            "That personnel record could not be found.",
            "error",
        )

        return redirect(
            url_for("admin_personnel")
        )

    if request.method == "POST":
        validate_csrf_token()

        first_name = (
            request.form.get(
                "first_name",
                ""
            ).strip()
        )

        last_name = (
            request.form.get(
                "last_name",
                ""
            ).strip()
        )

        job_title = (
            request.form.get(
                "job_title",
                ""
            ).strip()
        )

        email = normalize_email(
            request.form.get(
                "email",
                ""
            )
        )

        phone = (
            request.form.get(
                "phone",
                ""
            ).strip()
        )

        worker_type = (
            request.form.get(
                "worker_type",
                "employee",
            ).strip()
        )

        pay_type = (
            request.form.get(
                "pay_type",
                "hourly",
            ).strip()
        )

        hourly_rate_text = (
            request.form.get(
                "hourly_rate",
                "",
            ).strip()
        )

        is_salesperson = (
            1
            if request.form.get(
                "is_salesperson"
            )
            else 0
        )

        is_time_worker = (
            1
            if request.form.get(
                "is_time_worker"
            )
            else 0
        )

        is_active = (
            1
            if request.form.get(
                "is_active"
            )
            else 0
        )

        errors = []

        if worker_type not in {
            "employee",
            "1099_contractor",
        }:
            errors.append(
                "Select a valid Worker Type."
            )

        if pay_type not in {
            "hourly",
            "salary",
        }:
            errors.append(
                "Select a valid Pay Type."
            )

        hourly_rate = None

        if hourly_rate_text:
            try:
                hourly_rate = float(
                    hourly_rate_text
                )

                if hourly_rate < 0:
                    errors.append(
                        "Hourly Rate cannot be negative."
                    )

            except ValueError:
                errors.append(
                    "Enter a valid Hourly Rate."
                )

        if pay_type == "salary":
            hourly_rate = None

        if not first_name:
            errors.append(
                "First name is required."
            )

        if not last_name:
            errors.append(
                "Last name is required."
            )

        if errors:
            connection.close()

            for error in errors:
                flash(
                    error,
                    "error",
                )

            return render_template(
                "admin_personnel_edit.html",
                person=person,
            )

        now = current_timestamp()

        connection.execute(
            """
            UPDATE company_personnel
            SET
                first_name = ?,
                last_name = ?,
                job_title = ?,
                email = ?,
                phone = ?,
                worker_type = ?,
                pay_type = ?,
                hourly_rate = ?,
                is_salesperson = ?,
                is_time_worker = ?,
                is_active = ?,
                updated_at = ?
            WHERE id = ?
            """,
            (
                first_name,
                last_name,
                job_title or None,
                email or None,
                phone or None,
                worker_type,
                pay_type,
                hourly_rate,
                is_salesperson,
                is_time_worker,
                is_active,
                now,
                personnel_id,
            ),
        )

        connection.commit()
        connection.close()

        write_audit_log(
            action="personnel_updated",
            category="company",
            description=(
                f"Personnel record updated: "
                f"{first_name} {last_name}."
            ),
            entity_type="company_personnel",
            entity_id=personnel_id,
        )

        flash(
            (
                f"{first_name} {last_name} "
                "was updated successfully."
            ),
            "success",
        )

        return redirect(
            url_for("admin_personnel")
        )

    connection.close()

    return render_template(
        "admin_personnel_edit.html",
        person=person,
    )

@app.route("/admin/quickbooks/connect")
@admin_required
def admin_quickbooks_connect():
    try:
        validate_quickbooks_configuration()

        discovery_document = (
            get_quickbooks_discovery_document()
        )

    except (
        QuickBooksConfigurationError,
        QuickBooksOAuthError,
    ):
        app.logger.exception(
            (
                "Unable to initialize "
                "QuickBooks authorization."
            )
        )

        flash(
            (
                "QuickBooks authorization could "
                "not be started."
            ),
            "error",
        )

        return redirect(
            url_for("admin_customers")
        )

    oauth_state = secrets.token_urlsafe(32)

    session[
        "quickbooks_oauth_state"
    ] = oauth_state

    session[
        "quickbooks_oauth_started_at"
    ] = datetime.now(
        UTC
    ).isoformat(
        timespec="seconds"
    )

    authorization_parameters = {
        "client_id": QUICKBOOKS_CLIENT_ID,
        "response_type": "code",
        "scope": QUICKBOOKS_ACCOUNTING_SCOPE,
        "redirect_uri": QUICKBOOKS_REDIRECT_URI,
        "state": oauth_state,
    }

    authorization_url = (
        discovery_document[
            "authorization_endpoint"
        ]
        + "?"
        + urlencode(
            authorization_parameters
        )
    )

    return redirect(
        authorization_url
    )

@app.route("/admin/quickbooks/callback")
@admin_required
def admin_quickbooks_callback():
    expected_state = session.pop(
        "quickbooks_oauth_state",
        None,
    )

    session.pop(
        "quickbooks_oauth_started_at",
        None,
    )

    returned_state = request.args.get(
        "state",
        "",
    )

    authorization_code = request.args.get(
        "code",
        "",
    )

    realm_id = request.args.get(
        "realmId",
        "",
    )

    oauth_error = request.args.get(
        "error",
        "",
    )

    if (
        not expected_state
        or not returned_state
        or not compare_digest(
            expected_state,
            returned_state,
        )
    ):
        write_audit_log(
            action="quickbooks_oauth_failed",
            category="quickbooks",
            description=(
                "QuickBooks authorization failed "
                "CSRF state validation."
            ),
        )

        flash(
            (
                "QuickBooks authorization could "
                "not be verified."
            ),
            "error",
        )

        return redirect(
            url_for("admin_customers")
        )

    if oauth_error:
        write_audit_log(
            action="quickbooks_oauth_cancelled",
            category="quickbooks",
            description=(
                "QuickBooks authorization was "
                "cancelled or rejected."
            ),
        )

        flash(
            (
                "QuickBooks was not connected."
            ),
            "error",
        )

        return redirect(
            url_for("admin_customers")
        )

    if (
        not authorization_code
        or not realm_id
    ):
        flash(
            (
                "QuickBooks did not return all "
                "required authorization information."
            ),
            "error",
        )

        return redirect(
            url_for("admin_customers")
        )

    try:
        discovery_document = (
            get_quickbooks_discovery_document()
        )

        token_response = requests.post(
            discovery_document[
                "token_endpoint"
            ],
            auth=(
                QUICKBOOKS_CLIENT_ID,
                QUICKBOOKS_CLIENT_SECRET,
            ),
            data={
                "grant_type": (
                    "authorization_code"
                ),
                "code": authorization_code,
                "redirect_uri": (
                    QUICKBOOKS_REDIRECT_URI
                ),
            },
            headers={
                "Accept": "application/json",
                "Content-Type": (
                    "application/"
                    "x-www-form-urlencoded"
                ),
            },
            timeout=15,
        )

        intuit_tid = token_response.headers.get(
            "intuit_tid"
        )

        token_response.raise_for_status()

        token_data = token_response.json()

        access_token = token_data.get(
            "access_token"
        )

        refresh_token = token_data.get(
            "refresh_token"
        )

        access_expires_in = token_data.get(
            "expires_in"
        )

        refresh_expires_in = token_data.get(
            "x_refresh_token_expires_in"
        )

        if (
            not access_token
            or not refresh_token
            or not access_expires_in
        ):
            raise QuickBooksOAuthError(
                (
                    "Intuit did not return all "
                    "required OAuth tokens."
                )
            )

        save_quickbooks_connection(
            realm_id=realm_id,
            access_token=access_token,
            refresh_token=refresh_token,
            access_token_expires_in=(
                access_expires_in
            ),
            refresh_token_expires_in=(
                refresh_expires_in
            ),
        )

    except (
        requests.RequestException,
        ValueError,
        QuickBooksConfigurationError,
        QuickBooksOAuthError,
    ):
        app.logger.exception(
            (
                "QuickBooks OAuth token exchange "
                "failed. intuit_tid=%s"
            ),
            intuit_tid
            if "intuit_tid" in locals()
            else None,
        )

        flash(
            (
                "QuickBooks authorization could "
                "not be completed."
            ),
            "error",
        )

        return redirect(
            url_for("admin_customers")
        )

    write_audit_log(
        action="quickbooks_connected",
        category="quickbooks",
        description=(
            "QuickBooks Online was connected."
        ),
    )

    flash(
        (
            "QuickBooks Online was connected "
            "successfully."
        ),
        "success",
    )

    return redirect(
        url_for("admin_customers")
    )

@app.route(
    "/admin/quickbooks/customers/preview"
)
@admin_required
def admin_quickbooks_customers_preview():
    try:
        quickbooks_customers = (
            query_quickbooks_customers(
                start_position=1,
                max_results=25,
            )
        )

    except QuickBooksOAuthError:
        app.logger.exception(
            (
                "Unable to preview "
                "QuickBooks customers."
            )
        )

        flash(
            (
                "QuickBooks customer data "
                "could not be retrieved."
            ),
            "error",
        )

        return redirect(
            url_for("admin_customers")
        )

    mapped_customers = [
        map_quickbooks_customer_for_testa(
            customer
        )
        for customer in quickbooks_customers
    ]

    ready_count = sum(
        1
        for customer in mapped_customers
        if customer["ready_without_review"]
    )

    review_count = sum(
        1
        for customer in mapped_customers
        if customer["needs_review"]
    )

    return render_template(
        "admin_quickbooks_customers_preview.html",
        quickbooks_customers=(
            quickbooks_customers
        ),
        mapped_customers=(
            mapped_customers
        ),
        ready_count=ready_count,
        review_count=review_count,
    )

@app.route(
    "/admin/quickbooks/customers/import",
    methods=["POST"],
)
@admin_required
def admin_quickbooks_customers_import():
    validate_csrf_token()

    try:
        job_id = (
            create_quickbooks_customer_import_job()
        )

    except QuickBooksOAuthError:
        app.logger.exception(
            (
                "QuickBooks customer import "
                "could not be started."
            )
        )

        flash(
            (
                "QuickBooks customers could not "
                "be imported."
            ),
            "error",
        )

        return redirect(
            url_for(
                "admin_quickbooks_customers_preview"
            )
        )

    except Exception:
        app.logger.exception(
            (
                "Unexpected QuickBooks customer "
                "import start failure."
            )
        )

        flash(
            (
                "The QuickBooks customer import "
                "could not be started."
            ),
            "error",
        )

        return redirect(
            url_for(
                "admin_quickbooks_customers_preview"
            )
        )

    return redirect(
        url_for(
            "admin_quickbooks_customer_import_status",
            job_id=job_id,
        )
    )

@app.route(
    "/admin/quickbooks/customers/import/<int:job_id>"
)
@admin_required
def admin_quickbooks_customer_import_status(
    job_id,
):
    job = get_quickbooks_customer_import_job(
        job_id
    )

    if job is None:
        abort(404)

    connection_data = (
        get_quickbooks_connection()
    )

    if (
        connection_data is None
        or job["environment"]
            != QUICKBOOKS_ENVIRONMENT
        or job["quickbooks_realm_id"]
            != connection_data["realm_id"]
    ):
        abort(404)

    return render_template(
        "admin_quickbooks_customer_import_status.html",
        import_job=job,
    )

@app.route(
    "/admin/quickbooks/customers/import/"
    "<int:job_id>/process",
    methods=["POST"],
)
@admin_required
def admin_quickbooks_customer_import_process(
    job_id,
):
    validate_csrf_token()

    job = get_quickbooks_customer_import_job(
        job_id
    )

    if job is None:
        return jsonify(
            {
                "success": False,
                "message": (
                    "Import job could not be found."
                ),
            }
        ), 404

    if job["status"] == "completed":
        return jsonify(
            {
                "success": True,
                "completed": True,
                "processed_count": (
                    job["processed_count"]
                ),
                "imported_count": (
                    job["imported_count"]
                ),
                "updated_count": (
                    job["updated_count"]
                ),
                "needs_review_count": (
                    job["needs_review_count"]
                ),
            }
        )

    if job["status"] == "failed":
        resume_quickbooks_customer_import_job(
            job_id
        )

    try:
        batch_results = (
            process_quickbooks_customer_import_batch(
                job_id
            )
        )

    except Exception as exc:
        app.logger.exception(
            (
                "QuickBooks customer import "
                "batch failed for job %s."
            ),
            job_id,
        )

        failed_job = (
            get_quickbooks_customer_import_job(
                job_id
            )
        )

        return jsonify(
            {
                "success": False,
                "completed": False,
                "message": (
                    "QuickBooks could not complete "
                    "this customer batch."
                ),
                "error_message": (
                    failed_job["error_message"]
                    if failed_job
                    else str(exc)
                ),
            }
        ), 500

    job = get_quickbooks_customer_import_job(
        job_id
    )

    if batch_results["completed"]:
        write_audit_log(
            action=(
                "quickbooks_customers_imported"
            ),
            category="quickbooks",
            description=(
                "QuickBooks customer "
                "synchronization completed. "
                f"{job['processed_count']} processed, "
                f"{job['imported_count']} added, "
                f"{job['updated_count']} updated, "
                f"{job['needs_review_count']} "
                "marked for review."
            ),
        )

    return jsonify(
        {
            "success": True,
            "completed": (
                batch_results["completed"]
            ),
            "batch_count": (
                batch_results["batch_count"]
            ),
            "processed_count": (
                job["processed_count"]
            ),
            "imported_count": (
                job["imported_count"]
            ),
            "updated_count": (
                job["updated_count"]
            ),
            "needs_review_count": (
                job["needs_review_count"]
            ),
            "next_start_position": (
                job["next_start_position"]
            ),
        }
    )

def get_customer_review_issues(
    customer,
    primary_contact,
):
    review_issues = []

    if customer["customer_type"] not in {
        "residential",
        "commercial",
    }:
        review_issues.append(
            "Customer type"
        )

    if (
        customer["customer_type"] == "commercial"
        and not (
            customer["commercial_name"]
            or ""
        ).strip()
    ):
        review_issues.append(
            "Commercial customer name"
        )

    if not (
        customer["address_line_1"]
        or ""
    ).strip():
        review_issues.append(
            "Address"
        )

    if not (
        customer["city"]
        or ""
    ).strip():
        review_issues.append(
            "City"
        )

    if not (
        customer["state"]
        or ""
    ).strip():
        review_issues.append(
            "State"
        )

    if not (
        customer["postal_code"]
        or ""
    ).strip():
        review_issues.append(
            "ZIP / Postal Code"
        )

    if primary_contact is None:
        review_issues.extend(
            [
                "Primary contact first name",
                "Primary contact last name",
                "Primary contact phone",
                "Primary contact email",
            ]
        )

        return review_issues

    if not (
        primary_contact["first_name"]
        or ""
    ).strip():
        review_issues.append(
            "Primary contact first name"
        )

    if not (
        primary_contact["last_name"]
        or ""
    ).strip():
        review_issues.append(
            "Primary contact last name"
        )

    if not (
        primary_contact["phone"]
        or ""
    ).strip():
        review_issues.append(
            "Primary contact phone"
        )

    if not (
        primary_contact["email"]
        or ""
    ).strip():
        review_issues.append(
            "Primary contact email"
        )

    return review_issues

def refresh_customer_review_status(
    connection,
    customer_id,
):
    customer = connection.execute(
        """
        SELECT *
        FROM customers
        WHERE id = ?
        """,
        (customer_id,),
    ).fetchone()

    if customer is None:
        return []

    primary_contact = connection.execute(
        """
        SELECT *
        FROM customer_contacts
        WHERE customer_id = ?
          AND is_primary = 1
          AND is_active = 1
        LIMIT 1
        """,
        (customer_id,),
    ).fetchone()

    review_issues = (
        get_customer_review_issues(
            customer,
            primary_contact,
        )
    )

    review_notes = None

    if review_issues:
        review_notes = (
            "Profile may need updating. "
            "Missing: "
            + ", ".join(
                review_issues
            )
            + "."
        )

    connection.execute(
        """
        UPDATE customers
        SET
            needs_review = ?,
            review_notes = ?,
            updated_at = ?
        WHERE id = ?
        """,
        (
            1
            if review_issues
            else 0,
            review_notes,
            current_timestamp(),
            customer_id,
        ),
    )

    return review_issues

WORK_ORDER_START_NUMBER = 3000

LABOR_OVERTIME_MULTIPLIER = 1.5
LABOR_DOUBLE_TIME_MULTIPLIER = 2.0

def get_next_work_order_number(
    connection,
):
    current_number = connection.execute(
        """
        SELECT MAX(work_order_number)
        FROM work_orders
        """
    ).fetchone()[0]

    if current_number is None:
        return WORK_ORDER_START_NUMBER

    return max(
        WORK_ORDER_START_NUMBER,
        int(current_number) + 1,
    )

def format_work_order_number(
    work_order_number,
):
    return (
        f"WO-{int(work_order_number)}"
    )

def calculate_work_order_time(
    time_in,
    time_out,
    lunch_applies,
):
    start_time = datetime.strptime(
        time_in,
        "%H:%M",
    )

    end_time = datetime.strptime(
        time_out,
        "%H:%M",
    )

    elapsed_hours = (
        end_time - start_time
    ).total_seconds() / 3600

    lunch_hours = (
        0.5
        if lunch_applies
        else 0.0
    )

    total_hours = max(
        elapsed_hours - lunch_hours,
        0.0,
    )

    return {
        "lunch_hours": lunch_hours,
        "total_hours": round(
            total_hours,
            2,
        ),
    }

def get_personnel_labor_snapshot(
    personnel,
):
    pay_type = personnel[
        "pay_type"
    ]

    if pay_type == "hourly":
        return {
            "pay_type_snapshot": (
                "hourly"
            ),
            "hourly_rate_snapshot": (
                personnel[
                    "hourly_rate"
                ]
            ),
            "overtime_multiplier_snapshot": (
                LABOR_OVERTIME_MULTIPLIER
            ),
            "double_time_multiplier_snapshot": (
                LABOR_DOUBLE_TIME_MULTIPLIER
            ),
        }

    return {
        "pay_type_snapshot": "salary",
        "hourly_rate_snapshot": None,
        "overtime_multiplier_snapshot": None,
        "double_time_multiplier_snapshot": None,
    }

def calculate_time_entry_labor_cost(
    time_entry,
):
    straight_time_hours = float(
        time_entry[
            "straight_time_hours"
        ]
        or 0
    )

    overtime_hours = float(
        time_entry[
            "overtime_hours"
        ]
        or 0
    )

    double_time_hours = float(
        time_entry[
            "double_time_hours"
        ]
        or 0
    )

    total_hours = (
        straight_time_hours
        + overtime_hours
        + double_time_hours
    )

    pay_type_snapshot = (
        time_entry[
            "pay_type_snapshot"
        ]
    )

    if pay_type_snapshot == "salary":
        return {
            "status": "salary",
            "straight_time_cost": None,
            "overtime_cost": None,
            "double_time_cost": None,
            "total_cost": None,
            "total_hours": total_hours,
        }

    if pay_type_snapshot != "hourly":
        return {
            "status": "missing_snapshot",
            "straight_time_cost": None,
            "overtime_cost": None,
            "double_time_cost": None,
            "total_cost": None,
            "total_hours": total_hours,
        }

    hourly_rate = (
        time_entry[
            "hourly_rate_snapshot"
        ]
    )

    if hourly_rate is None:
        return {
            "status": "missing_rate",
            "straight_time_cost": None,
            "overtime_cost": None,
            "double_time_cost": None,
            "total_cost": None,
            "total_hours": total_hours,
        }

    hourly_rate = float(
        hourly_rate
    )

    overtime_multiplier = (
        time_entry[
            "overtime_multiplier_snapshot"
        ]
    )

    double_time_multiplier = (
        time_entry[
            "double_time_multiplier_snapshot"
        ]
    )

    if (
        overtime_hours > 0
        and overtime_multiplier is None
    ):
        return {
            "status": "missing_multiplier",
            "straight_time_cost": None,
            "overtime_cost": None,
            "double_time_cost": None,
            "total_cost": None,
            "total_hours": total_hours,
        }

    if (
        double_time_hours > 0
        and double_time_multiplier is None
    ):
        return {
            "status": "missing_multiplier",
            "straight_time_cost": None,
            "overtime_cost": None,
            "double_time_cost": None,
            "total_cost": None,
            "total_hours": total_hours,
        }

    straight_time_cost = round(
        straight_time_hours
        * hourly_rate,
        2,
    )

    overtime_cost = round(
        overtime_hours
        * hourly_rate
        * float(
            overtime_multiplier
            or 0
        ),
        2,
    )

    double_time_cost = round(
        double_time_hours
        * hourly_rate
        * float(
            double_time_multiplier
            or 0
        ),
        2,
    )

    total_cost = round(
        straight_time_cost
        + overtime_cost
        + double_time_cost,
        2,
    )

    return {
        "status": "costed",
        "straight_time_cost": (
            straight_time_cost
        ),
        "overtime_cost": overtime_cost,
        "double_time_cost": (
            double_time_cost
        ),
        "total_cost": total_cost,
        "total_hours": total_hours,
    }


def get_work_order_labor_cost_summary(
    connection,
    work_order_id,
):
    time_entries = connection.execute(
        """
        SELECT
            work_order_time_entries.*,

            company_personnel.first_name
                AS worker_first_name,

            company_personnel.last_name
                AS worker_last_name,

            company_personnel.job_title
                AS worker_job_title

        FROM work_order_time_entries

        JOIN company_personnel
            ON company_personnel.id =
                work_order_time_entries.personnel_id

        WHERE
            work_order_time_entries.work_order_id = ?

        ORDER BY
            work_order_time_entries.work_date ASC,
            COALESCE(
                work_order_time_entries.time_in,
                ''
            ) ASC,
            work_order_time_entries.id ASC
        """,
        (work_order_id,),
    ).fetchall()

    straight_time_hours = 0.0
    overtime_hours = 0.0
    double_time_hours = 0.0

    straight_time_cost = 0.0
    overtime_cost = 0.0
    double_time_cost = 0.0

    salary_hours = 0.0
    uncosted_hours = 0.0

    costed_entry_count = 0
    salary_entry_count = 0
    uncosted_entry_count = 0

    entry_details = []

    for time_entry in time_entries:
        labor_cost = (
            calculate_time_entry_labor_cost(
                time_entry
            )
        )

        entry_st_hours = float(
            time_entry[
                "straight_time_hours"
            ]
            or 0
        )

        entry_ot_hours = float(
            time_entry[
                "overtime_hours"
            ]
            or 0
        )

        entry_dt_hours = float(
            time_entry[
                "double_time_hours"
            ]
            or 0
        )

        straight_time_hours += (
            entry_st_hours
        )

        overtime_hours += (
            entry_ot_hours
        )

        double_time_hours += (
            entry_dt_hours
        )

        if (
            labor_cost["status"]
            == "costed"
        ):
            costed_entry_count += 1

            straight_time_cost += (
                labor_cost[
                    "straight_time_cost"
                ]
            )

            overtime_cost += (
                labor_cost[
                    "overtime_cost"
                ]
            )

            double_time_cost += (
                labor_cost[
                    "double_time_cost"
                ]
            )

        elif (
            labor_cost["status"]
            == "salary"
        ):
            salary_entry_count += 1

            salary_hours += (
                labor_cost[
                    "total_hours"
                ]
            )

        else:
            uncosted_entry_count += 1

            uncosted_hours += (
                labor_cost[
                    "total_hours"
                ]
            )

        entry_details.append(
            {
                "time_entry": (
                    time_entry
                ),
                "labor_cost": (
                    labor_cost
                ),
            }
        )

    total_labor_cost = round(
        straight_time_cost
        + overtime_cost
        + double_time_cost,
        2,
    )

    total_hours = round(
        straight_time_hours
        + overtime_hours
        + double_time_hours,
        2,
    )

    return {
        "straight_time_hours": round(
            straight_time_hours,
            2,
        ),
        "overtime_hours": round(
            overtime_hours,
            2,
        ),
        "double_time_hours": round(
            double_time_hours,
            2,
        ),
        "total_hours": total_hours,

        "straight_time_cost": round(
            straight_time_cost,
            2,
        ),
        "overtime_cost": round(
            overtime_cost,
            2,
        ),
        "double_time_cost": round(
            double_time_cost,
            2,
        ),
        "total_labor_cost": (
            total_labor_cost
        ),

        "salary_hours": round(
            salary_hours,
            2,
        ),
        "uncosted_hours": round(
            uncosted_hours,
            2,
        ),

        "costed_entry_count": (
            costed_entry_count
        ),
        "salary_entry_count": (
            salary_entry_count
        ),
        "uncosted_entry_count": (
            uncosted_entry_count
        ),

        "has_salary_labor": (
            salary_entry_count > 0
        ),
        "has_uncosted_labor": (
            uncosted_entry_count > 0
        ),

        "entries": entry_details,
    }

def format_work_order_clock_time(
    value,
):
    if not value:
        return ""

    try:
        parsed_time = datetime.strptime(
            value,
            "%H:%M",
        )

        return (
            parsed_time.strftime(
                "%I:%M %p"
            )
            .lstrip("0")
        )

    except ValueError:
        return str(value)


def refresh_work_order_time_totals(
    connection,
    work_order_id,
):
    totals = connection.execute(
        """
        SELECT
            COALESCE(
                SUM(total_hours),
                0
            ) AS total_hours

        FROM work_order_time_entries

        WHERE work_order_id = ?
        """,
        (work_order_id,),
    ).fetchone()

    connection.execute(
        """
        UPDATE work_orders
        SET
            total_labor_hours = ?,
            updated_at = ?
        WHERE id = ?
        """,
        (
            totals["total_hours"],
            current_timestamp(),
            work_order_id,
        ),
    )

def get_work_week_bounds(work_date):
    parsed_date = datetime.strptime(
        work_date,
        "%Y-%m-%d",
    )

    days_since_sunday = (
        parsed_date.weekday() + 1
    ) % 7

    week_start = (
        parsed_date
        - timedelta(
            days=days_since_sunday
        )
    )

    week_end = (
        week_start
        + timedelta(days=6)
    )

    return (
        week_start.strftime("%Y-%m-%d"),
        week_end.strftime("%Y-%m-%d"),
    )


def refresh_personnel_week_time_classification(
    connection,
    personnel_id,
    work_date,
):
    week_start, week_end = (
        get_work_week_bounds(
            work_date
        )
    )

    time_entries = connection.execute(
        """
        SELECT
            id,
            work_date,
            time_in,
            total_hours,
            is_double_time

        FROM work_order_time_entries

        WHERE personnel_id = ?
          AND work_date >= ?
          AND work_date <= ?

        ORDER BY
            work_date ASC,
            COALESCE(
                time_in,
                ''
            ) ASC,
            id ASC
        """,
        (
            personnel_id,
            week_start,
            week_end,
        ),
    ).fetchall()

    accumulated_regular_hours = 0.0

    for time_entry in time_entries:
        total_hours = float(
            time_entry[
                "total_hours"
            ]
            or 0
        )

        if time_entry[
            "is_double_time"
        ]:
            straight_time_hours = 0.0
            overtime_hours = 0.0
            double_time_hours = (
                total_hours
            )

        else:
            remaining_straight_time = max(
                0.0,
                40.0
                - accumulated_regular_hours,
            )

            straight_time_hours = min(
                total_hours,
                remaining_straight_time,
            )

            overtime_hours = max(
                0.0,
                total_hours
                - straight_time_hours,
            )

            double_time_hours = 0.0

            accumulated_regular_hours += (
                total_hours
            )

        connection.execute(
            """
            UPDATE work_order_time_entries
            SET
                straight_time_hours = ?,
                overtime_hours = ?,
                double_time_hours = ?
            WHERE id = ?
            """,
            (
                straight_time_hours,
                overtime_hours,
                double_time_hours,
                time_entry["id"],
            ),
        )

def get_work_order_photo_directory(
    work_order_id,
):
    return os.path.join(
        WORK_ORDER_UPLOAD_ROOT,
        str(work_order_id),
    )


def prepare_work_order_photo_image(
    uploaded_file,
):
    try:
        image = Image.open(
            uploaded_file.stream
        )

        image.load()

    except (
        UnidentifiedImageError,
        OSError,
    ) as exc:
        raise ValueError(
            "The uploaded file is not a valid image."
        ) from exc

    image = ImageOps.exif_transpose(
        image
    )

    if image.mode in {
        "RGBA",
        "LA",
    }:
        background = Image.new(
            "RGB",
            image.size,
            "white",
        )

        alpha_channel = image.getchannel(
            "A"
        )

        background.paste(
            image.convert("RGB"),
            mask=alpha_channel,
        )

        image = background

    elif image.mode != "RGB":
        image = image.convert(
            "RGB"
        )

    return image


def save_work_order_photo(
    uploaded_file,
    work_order_id,
):
    original_filename = secure_filename(
        uploaded_file.filename
        or ""
    )

    if (
        not original_filename
        or not allowed_image_file(
            original_filename
        )
    ):
        raise ValueError(
            (
                "Only JPG, JPEG, PNG, and WebP "
                "photos can be uploaded."
            )
        )

    image = prepare_work_order_photo_image(
        uploaded_file
    )

    image.thumbnail(
        (
            WORK_ORDER_PHOTO_MAX_DIMENSION,
            WORK_ORDER_PHOTO_MAX_DIMENSION,
        ),
        Image.Resampling.LANCZOS,
    )

    unique_id = secrets.token_hex(
        12
    )

    filename = (
        f"{unique_id}.jpg"
    )

    thumbnail_filename = (
        f"{unique_id}_thumb.jpg"
    )

    upload_directory = (
        get_work_order_photo_directory(
            work_order_id
        )
    )

    os.makedirs(
        upload_directory,
        exist_ok=True,
    )

    full_path = os.path.join(
        upload_directory,
        filename,
    )

    thumbnail_path = os.path.join(
        upload_directory,
        thumbnail_filename,
    )

    image.save(
        full_path,
        format="JPEG",
        quality=(
            WORK_ORDER_PHOTO_JPEG_QUALITY
        ),
        optimize=True,
    )

    thumbnail = image.copy()

    thumbnail.thumbnail(
        (
            WORK_ORDER_PHOTO_THUMBNAIL_DIMENSION,
            WORK_ORDER_PHOTO_THUMBNAIL_DIMENSION,
        ),
        Image.Resampling.LANCZOS,
    )

    thumbnail.save(
        thumbnail_path,
        format="JPEG",
        quality=78,
        optimize=True,
    )

    return {
        "filename": filename,
        "thumbnail_filename": (
            thumbnail_filename
        ),
        "original_filename": (
            original_filename
        ),
    }

@app.route("/admin/customers")
@admin_required
def admin_customers():
    search_query = request.args.get(
        "q",
        "",
    ).strip()

    status_filter = request.args.get(
        "status",
        "active",
    ).strip().lower()

    customer_type_filter = request.args.get(
        "type",
        "all",
    ).strip().lower()

    try:
        page = int(
            request.args.get(
                "page",
                1,
            )
        )

    except ValueError:
        page = 1

    if page < 1:
        page = 1

    if status_filter not in {
        "active",
        "inactive",
        "all",
    }:
        status_filter = "active"

    if customer_type_filter not in {
        "residential",
        "commercial",
        "all",
    }:
        customer_type_filter = "all"

    page_size = 50

    connection = get_db_connection()

    stats = connection.execute(
        """
        SELECT
            COUNT(*) AS customer_count,

            SUM(
                CASE
                    WHEN status = 'active'
                    THEN 1
                    ELSE 0
                END
            ) AS active_customer_count,

            SUM(
                CASE
                    WHEN customer_type = 'commercial'
                    THEN 1
                    ELSE 0
                END
            ) AS commercial_customer_count,

            SUM(
                CASE
                    WHEN customer_type = 'residential'
                    THEN 1
                    ELSE 0
                END
            ) AS residential_customer_count,

            SUM(
                CASE
                    WHEN needs_review = 1
                    THEN 1
                    ELSE 0
                END
            ) AS needs_review_count

        FROM customers
        """
    ).fetchone()

    where_clauses = []
    query_parameters = []

    if status_filter != "all":
        where_clauses.append(
            "customers.status = ?"
        )

        query_parameters.append(
            status_filter
        )

    if customer_type_filter != "all":
        where_clauses.append(
            "customers.customer_type = ?"
        )

        query_parameters.append(
            customer_type_filter
        )

    if search_query:
        search_value = (
            f"%{search_query}%"
        )

        where_clauses.append(
            """
            (
                customers.display_name
                    LIKE ? COLLATE NOCASE

                OR customers.commercial_name
                    LIKE ? COLLATE NOCASE

                OR primary_contact.first_name
                    LIKE ? COLLATE NOCASE

                OR primary_contact.last_name
                    LIKE ? COLLATE NOCASE

                OR (
                    COALESCE(
                        primary_contact.first_name,
                        ''
                    )
                    || ' '
                    || COALESCE(
                        primary_contact.last_name,
                        ''
                    )
                ) LIKE ? COLLATE NOCASE

                OR primary_contact.phone
                    LIKE ? COLLATE NOCASE

                OR primary_contact.email
                    LIKE ? COLLATE NOCASE

                OR customers.address_line_1
                    LIKE ? COLLATE NOCASE

                OR customers.address_line_2
                    LIKE ? COLLATE NOCASE

                OR customers.city
                    LIKE ? COLLATE NOCASE

                OR customers.state
                    LIKE ? COLLATE NOCASE

                OR customers.postal_code
                    LIKE ? COLLATE NOCASE

                OR customers.quickbooks_customer_id
                    LIKE ? COLLATE NOCASE
            )
            """
        )

        query_parameters.extend(
            [search_value] * 13
        )

    where_sql = ""

    if where_clauses:
        where_sql = (
            "WHERE "
            + " AND ".join(
                where_clauses
            )
        )

    filtered_count = connection.execute(
        f"""
        SELECT
            COUNT(*) AS total

        FROM customers

        LEFT JOIN customer_contacts
            AS primary_contact
            ON primary_contact.customer_id
                = customers.id
           AND primary_contact.is_primary = 1

        {where_sql}
        """,
        query_parameters,
    ).fetchone()["total"]

    total_pages = max(
        1,
        (
            filtered_count
            + page_size
            - 1
        )
        // page_size,
    )

    if page > total_pages:
        page = total_pages

    offset = (
        page - 1
    ) * page_size

    customer_rows = connection.execute(
        f"""
        SELECT
            customers.id,
            customers.customer_type,
            customers.commercial_name,
            customers.display_name,
            customers.is_general_contractor,

            customers.address_line_1,
            customers.address_line_2,
            customers.city,
            customers.state,
            customers.postal_code,

            customers.quickbooks_environment,
            customers.quickbooks_customer_id,
            customers.quickbooks_parent_customer_id,
            customers.quickbooks_fully_qualified_name,
            customers.quickbooks_last_synced_at,

            customers.parent_customer_id,
            customers.needs_review,
            customers.review_notes,

            customers.status,
            customers.created_at,
            customers.updated_at,

            primary_contact.first_name
                AS primary_first_name,
            primary_contact.last_name
                AS primary_last_name,
            primary_contact.phone
                AS primary_phone,
            primary_contact.phone_type
                AS primary_phone_type,
            primary_contact.email
                AS primary_email,

            salesperson.first_name
                AS salesperson_first_name,
            salesperson.last_name
                AS salesperson_last_name,

            parent_customer.display_name
                AS parent_display_name,
            parent_customer.commercial_name
                AS parent_commercial_name

        FROM customers

        LEFT JOIN customer_contacts
            AS primary_contact
            ON primary_contact.customer_id
                = customers.id
           AND primary_contact.is_primary = 1

        LEFT JOIN company_personnel
            AS salesperson
            ON salesperson.id
                = customers.default_salesperson_id

        LEFT JOIN customers
            AS parent_customer
            ON parent_customer.id
                = customers.parent_customer_id

        {where_sql}

        ORDER BY
            COALESCE(
                NULLIF(
                    customers.display_name,
                    ''
                ),
                NULLIF(
                    customers.commercial_name,
                    ''
                ),
                NULLIF(
                    TRIM(
                        COALESCE(
                            primary_contact.first_name,
                            ''
                        )
                        || ' '
                        || COALESCE(
                            primary_contact.last_name,
                            ''
                        )
                    ),
                    ''
                ),
                'Unnamed Customer'
            ) COLLATE NOCASE,
            customers.id

        LIMIT ?
        OFFSET ?
        """,
        (
            *query_parameters,
            page_size,
            offset,
        ),
    ).fetchall()

    connection.close()

    latest_quickbooks_import_job = (
        get_latest_connected_quickbooks_customer_import_job()
    )

    return render_template(
        "admin_customers.html",
        customers=customer_rows,

        customer_count=(
            stats["customer_count"]
            or 0
        ),
        active_customer_count=(
            stats["active_customer_count"]
            or 0
        ),
        commercial_customer_count=(
            stats["commercial_customer_count"]
            or 0
        ),
        residential_customer_count=(
            stats["residential_customer_count"]
            or 0
        ),
        needs_review_count=(
            stats["needs_review_count"]
            or 0
        ),

        quickbooks_import_job=(
            latest_quickbooks_import_job
        ),

        search_query=search_query,
        status_filter=status_filter,
        customer_type_filter=(
            customer_type_filter
        ),

        filtered_count=filtered_count,
        page=page,
        page_size=page_size,
        total_pages=total_pages,
        has_previous_page=(
            page > 1
        ),
        has_next_page=(
            page < total_pages
        ),
    )

@app.route(
    "/admin/customers/new",
    methods=["GET", "POST"],
)
@admin_required
def admin_customer_new():
    connection = get_db_connection()

    salespeople = connection.execute(
        """
        SELECT
            id,
            first_name,
            last_name,
            job_title
        FROM company_personnel
        WHERE is_active = 1
          AND is_salesperson = 1
        ORDER BY
            last_name COLLATE NOCASE,
            first_name COLLATE NOCASE
        """
    ).fetchall()

    billing_customers = connection.execute(
        """
        SELECT
            customers.id,
            customers.customer_type,
            customers.commercial_name,
            primary_contact.first_name,
            primary_contact.last_name
        FROM customers

        LEFT JOIN customer_contacts AS primary_contact
            ON primary_contact.customer_id = customers.id
           AND primary_contact.is_primary = 1

        WHERE customers.status = 'active'

        ORDER BY
            CASE
                WHEN customers.customer_type = 'commercial'
                    THEN COALESCE(
                        customers.commercial_name,
                        ''
                    )
                ELSE COALESCE(
                    primary_contact.last_name,
                    ''
                )
            END COLLATE NOCASE
        """
    ).fetchall()

    if request.method == "POST":
        validate_csrf_token()

        customer_type = (
            request.form.get(
                "customer_type",
                ""
            )
            .strip()
            .lower()
        )

        commercial_name = (
            request.form.get(
                "commercial_name",
                ""
            ).strip()
        )

        first_name = (
            request.form.get(
                "first_name",
                ""
            ).strip()
        )

        last_name = (
            request.form.get(
                "last_name",
                ""
            ).strip()
        )

        address_line_1 = (
            request.form.get(
                "address_line_1",
                ""
            ).strip()
        )

        address_line_2 = (
            request.form.get(
                "address_line_2",
                ""
            ).strip()
        )

        city = (
            request.form.get(
                "city",
                ""
            ).strip()
        )

        state = (
            request.form.get(
                "state",
                ""
            ).strip()
            .upper()
        )

        postal_code = (
            request.form.get(
                "postal_code",
                ""
            ).strip()
        )

        phone = (
            request.form.get(
                "phone",
                ""
            ).strip()
        )

        phone_type = (
            request.form.get(
                "phone_type",
                ""
            )
            .strip()
            .lower()
        )

        email = normalize_email(
            request.form.get(
                "email",
                ""
            )
        )

        job_title = (
            request.form.get(
                "job_title",
                ""
            ).strip()
        )

        salesperson_id = (
            request.form.get(
                "salesperson_id",
                ""
            ).strip()
        )

        is_general_contractor = (
            1
            if request.form.get(
                "is_general_contractor"
            )
            else 0
        )

        uses_third_party_billing = (
            1
            if request.form.get(
                "uses_third_party_billing"
            )
            else 0
        )

        default_billing_customer_id = (
            request.form.get(
                "default_billing_customer_id",
                ""
            ).strip()
        )

        notes = (
            request.form.get(
                "notes",
                ""
            ).strip()
        )

        errors = []

        if customer_type not in {
            "residential",
            "commercial",
        }:
            errors.append(
                "Select Residential or Commercial."
            )

        if (
            customer_type == "commercial"
            and not commercial_name
        ):
            errors.append(
                "Commercial Customer Name is required."
            )

        if not first_name:
            errors.append(
                "Primary contact first name is required."
            )

        if not last_name:
            errors.append(
                "Primary contact last name is required."
            )

        if not address_line_1:
            errors.append(
                "Address is required."
            )

        if not city:
            errors.append(
                "City is required."
            )

        if not state:
            errors.append(
                "State is required."
            )

        if not postal_code:
            errors.append(
                "ZIP / Postal Code is required."
            )

        if not phone:
            errors.append(
                "Primary contact phone number is required."
            )

        if phone_type not in {
            "home",
            "mobile",
            "work",
        }:
            errors.append(
                "Select a phone type."
            )

        if not email:
            errors.append(
                "Primary contact email is required."
            )

        if (
            uses_third_party_billing
            and not default_billing_customer_id
        ):
            errors.append(
                (
                    "Select the default third-party "
                    "billing customer."
                )
            )

        if errors:
            connection.close()

            for error in errors:
                flash(
                    error,
                    "error",
                )

            return render_template(
                "admin_customer_new.html",
                salespeople=salespeople,
                billing_customers=billing_customers,
            )

        now = current_timestamp()

        cursor = connection.cursor()

        cursor.execute(
            """
            INSERT INTO customers (
                customer_type,
                commercial_name,
                is_general_contractor,
                address_line_1,
                address_line_2,
                city,
                state,
                postal_code,
                default_salesperson_id,
                uses_third_party_billing,
                default_billing_customer_id,
                status,
                notes,
                created_at,
                updated_at
            )
            VALUES (
                ?, ?, ?, ?, ?, ?, ?, ?, ?,
                ?, ?, 'active', ?, ?, ?
            )
            """,
            (
                customer_type,
                (
                    commercial_name
                    if customer_type == "commercial"
                    else None
                ),
                is_general_contractor,
                address_line_1,
                address_line_2 or None,
                city,
                state,
                postal_code,
                int(salesperson_id)
                if salesperson_id
                else None,
                uses_third_party_billing,
                int(default_billing_customer_id)
                if default_billing_customer_id
                else None,
                notes or None,
                now,
                now,
            ),
        )

        customer_id = cursor.lastrowid

        cursor.execute(
            """
            INSERT INTO customer_contacts (
                customer_id,
                first_name,
                last_name,
                job_title,
                phone,
                phone_type,
                email,
                is_primary,
                is_billing_contact,
                is_active,
                created_at,
                updated_at
            )
            VALUES (
                ?, ?, ?, ?, ?, ?, ?,
                1, 0, 1, ?, ?
            )
            """,
            (
                customer_id,
                first_name,
                last_name,
                job_title or None,
                phone,
                phone_type,
                email,
                now,
                now,
            ),
        )

        connection.commit()
        connection.close()

        quickbooks_sync = (
            automatically_sync_customer_to_quickbooks(
                customer_id
            )
        )

        customer_display_name = (
            commercial_name
            if customer_type == "commercial"
            else f"{first_name} {last_name}"
        )

        write_audit_log(
            action="customer_created",
            category="customers",
            description=(
                f"Customer created: "
                f"{customer_display_name}."
            ),
            entity_type="customer",
            entity_id=customer_id,
        )

        if (
            quickbooks_sync["attempted"]
            and not quickbooks_sync["succeeded"]
        ):
            flash(
                (
                    f"{customer_display_name} was added "
                    "successfully, but QuickBooks could "
                    "not be updated. The customer can be "
                    "synchronized again from its profile."
                ),
                "error",
            )

        else:
            flash(
                (
                    f"{customer_display_name} "
                    "was added successfully."
                ),
                "success",
            )

        return redirect(
            url_for("admin_customers")
        )

    connection.close()

    return render_template(
        "admin_customer_new.html",
        salespeople=salespeople,
        billing_customers=billing_customers,
    )

@app.route(
    "/admin/customers/<int:customer_id>"
)
@admin_required
def admin_customer_detail(
    customer_id,
):
    connection = get_db_connection()

    customer = connection.execute(
        """
        SELECT
            customers.*,

            salesperson.first_name
                AS salesperson_first_name,
            salesperson.last_name
                AS salesperson_last_name,

            billing_customer.display_name
                AS billing_display_name,
            billing_customer.commercial_name
                AS billing_commercial_name,

            parent_customer.display_name
                AS parent_display_name,
            parent_customer.commercial_name
                AS parent_commercial_name

        FROM customers

        LEFT JOIN company_personnel
            AS salesperson
            ON salesperson.id
                = customers.default_salesperson_id

        LEFT JOIN customers
            AS billing_customer
            ON billing_customer.id
                = customers.default_billing_customer_id

        LEFT JOIN customers
            AS parent_customer
            ON parent_customer.id
                = customers.parent_customer_id

        WHERE customers.id = ?
        """,
        (customer_id,),
    ).fetchone()

    if customer is None:
        connection.close()
        abort(404)

    contacts = connection.execute(
        """
        SELECT *
        FROM customer_contacts
        WHERE customer_id = ?
        ORDER BY
            is_primary DESC,
            is_active DESC,
            last_name COLLATE NOCASE,
            first_name COLLATE NOCASE,
            id
        """,
        (customer_id,),
    ).fetchall()

    primary_contact = next(
        (
            contact
            for contact in contacts
            if (
                contact["is_primary"]
                and contact["is_active"]
            )
        ),
        None,
    )

    review_issues = (
        get_customer_review_issues(
            customer,
            primary_contact,
        )
    )

    work_order_page = request.args.get(
        "wo_page",
        1,
        type=int,
    )

    if work_order_page < 1:
        work_order_page = 1

    work_orders_per_page = 10

    work_order_count = connection.execute(
        """
        SELECT COUNT(*)
        FROM work_orders
        WHERE customer_id = ?
        """,
        (customer_id,),
    ).fetchone()[0]

    work_order_total_pages = max(
        1,
        (
            work_order_count
            + work_orders_per_page
            - 1
        )
        // work_orders_per_page,
    )

    if (
        work_order_page
        > work_order_total_pages
    ):
        work_order_page = (
            work_order_total_pages
        )

    work_order_offset = (
        (work_order_page - 1)
        * work_orders_per_page
    )

    customer_work_orders = (
        connection.execute(
            """
            SELECT
                work_orders.*
            FROM work_orders
            WHERE customer_id = ?
            ORDER BY
                work_order_number DESC,
                id DESC
            LIMIT ?
            OFFSET ?
            """,
            (
                customer_id,
                work_orders_per_page,
                work_order_offset,
            ),
        ).fetchall()
    )

    connection.close()

    customer_name = (
        customer["display_name"]
        or customer["commercial_name"]
        or (
            (
                f"{primary_contact['first_name'] or ''} "
                f"{primary_contact['last_name'] or ''}"
            ).strip()
            if primary_contact
            else ""
        )
        or "Unnamed Customer"
    )

    return render_template(
        "admin_customer_detail.html",
        customer=customer,
        contacts=contacts,
        primary_contact=primary_contact,
        customer_name=customer_name,
        review_issues=review_issues,
        customer_work_orders=(
            customer_work_orders
        ),
        work_order_count=work_order_count,
        work_order_page=work_order_page,
        work_order_total_pages=(
            work_order_total_pages
        ),
        format_work_order_number=(
            format_work_order_number
        ),
    )

@app.route(
    "/admin/customers/<int:customer_id>/quickbooks/sync",
    methods=["POST"],
)
@admin_required
def admin_customer_quickbooks_sync(
    customer_id,
):
    validate_csrf_token()

    connection = get_db_connection()

    customer = connection.execute(
        """
        SELECT
            id,
            display_name,
            commercial_name,
            quickbooks_customer_id
        FROM customers
        WHERE id = ?
        """,
        (customer_id,),
    ).fetchone()

    connection.close()

    if customer is None:
        abort(404)

    try:
        result = (
            sync_customer_to_quickbooks(
                customer_id
            )
        )

    except (
        QuickBooksConfigurationError,
        QuickBooksOAuthError,
        RuntimeError,
    ):
        app.logger.exception(
            (
                "Customer %s could not be "
                "synchronized to QuickBooks."
            ),
            customer_id,
        )

        flash(
            (
                "This customer could not be "
                "saved to QuickBooks."
            ),
            "error",
        )

        return redirect(
            url_for(
                "admin_customer_detail",
                customer_id=customer_id,
            )
        )

    customer_name = (
        customer["display_name"]
        or customer["commercial_name"]
        or "Customer"
    )

    if result["created"]:
        audit_action = (
            "quickbooks_customer_created"
        )

        audit_description = (
            f"{customer_name} was created "
            "in QuickBooks Online."
        )

        success_message = (
            "Customer created in QuickBooks "
            "successfully."
        )

    else:
        audit_action = (
            "quickbooks_customer_updated"
        )

        audit_description = (
            f"{customer_name} was updated "
            "in QuickBooks Online."
        )

        success_message = (
            "Customer synchronized with "
            "QuickBooks successfully."
        )

    write_audit_log(
        action=audit_action,
        category="quickbooks",
        description=audit_description,
        entity_type="customer",
        entity_id=customer_id,
    )

    flash(
        success_message,
        "success",
    )

    return redirect(
        url_for(
            "admin_customer_detail",
            customer_id=customer_id,
        )
    )

@app.route(
    "/admin/customers/<int:customer_id>/contacts/add",
    methods=["POST"],
)
@admin_required
def admin_customer_contact_add(
    customer_id,
):
    validate_csrf_token()

    connection = get_db_connection()

    customer = connection.execute(
        """
        SELECT id
        FROM customers
        WHERE id = ?
        """,
        (customer_id,),
    ).fetchone()

    if customer is None:
        connection.close()
        abort(404)

    first_name = (
        request.form.get(
            "first_name",
            ""
        ).strip()
    )

    last_name = (
        request.form.get(
            "last_name",
            ""
        ).strip()
    )

    job_title = (
        request.form.get(
            "job_title",
            ""
        ).strip()
    )

    phone = (
        request.form.get(
            "phone",
            ""
        ).strip()
    )

    phone_type = (
        request.form.get(
            "phone_type",
            ""
        )
        .strip()
        .lower()
    )

    email = normalize_email(
        request.form.get(
            "email",
            ""
        )
    )

    make_primary = bool(
        request.form.get(
            "is_primary"
        )
    )

    errors = []

    if not first_name:
        errors.append(
            "Contact first name is required."
        )

    if not last_name:
        errors.append(
            "Contact last name is required."
        )

    if not phone:
        errors.append(
            "Contact phone number is required."
        )

    if (
        phone_type
        and phone_type not in {
            "home",
            "mobile",
            "work",
        }
    ):
        errors.append(
            "Select a valid phone type."
        )

    if not email:
        errors.append(
            "Contact email address is required."
        )

    if errors:
        connection.close()

        for error in errors:
            flash(
                error,
                "error",
            )

        return redirect(
            url_for(
                "admin_customer_detail",
                customer_id=customer_id,
            )
            + "#customer-contacts"
        )

    existing_primary = connection.execute(
        """
        SELECT id
        FROM customer_contacts
        WHERE customer_id = ?
          AND is_primary = 1
          AND is_active = 1
        LIMIT 1
        """,
        (customer_id,),
    ).fetchone()

    if existing_primary is None:
        make_primary = True

    now = current_timestamp()

    if make_primary:
        connection.execute(
            """
            UPDATE customer_contacts
            SET
                is_primary = 0,
                updated_at = ?
            WHERE customer_id = ?
              AND is_primary = 1
            """,
            (
                now,
                customer_id,
            ),
        )

    cursor = connection.execute(
        """
        INSERT INTO customer_contacts (
            customer_id,
            first_name,
            last_name,
            job_title,
            phone,
            phone_type,
            email,
            is_primary,
            is_billing_contact,
            is_active,
            notes,
            created_at,
            updated_at
        )
        VALUES (
            ?, ?, ?, ?, ?, ?, ?,
            ?, 0, 1, NULL, ?, ?
        )
        """,
        (
            customer_id,
            first_name,
            last_name,
            job_title or None,
            phone,
            phone_type or None,
            email,
            (
                1
                if make_primary
                else 0
            ),
            now,
            now,
        ),
    )

    contact_id = cursor.lastrowid

    refresh_customer_review_status(
        connection,
        customer_id,
    )

    connection.commit()
    connection.close()

    quickbooks_sync = {
        "attempted": False,
        "succeeded": False,
    }

    if make_primary:
        quickbooks_sync = (
            automatically_sync_customer_to_quickbooks(
                customer_id
            )
        )


    write_audit_log(
        action="customer_contact_created",
        category="customers",
        description=(
            "Customer contact created: "
            f"{first_name} {last_name}."
        ),
        entity_type="customer_contact",
        entity_id=contact_id,
    )

    if (
        quickbooks_sync["attempted"]
        and not quickbooks_sync["succeeded"]
    ):
        flash(
            (
                f"{first_name} {last_name} was added "
                "as a contact, but QuickBooks could "
                "not be updated with the new "
                "Primary Contact."
            ),
            "error",
        )

    else:
        flash(
            (
                f"{first_name} {last_name} "
                "was added as a contact."
            ),
            "success",
        )

    return redirect(
        url_for(
            "admin_customer_detail",
            customer_id=customer_id,
        )
        + "#customer-contacts"
    )


@app.route(
    "/admin/customers/<int:customer_id>/contacts/"
    "<int:contact_id>/update",
    methods=["POST"],
)
@admin_required
def admin_customer_contact_update(
    customer_id,
    contact_id,
):
    validate_csrf_token()

    connection = get_db_connection()

    contact = connection.execute(
        """
        SELECT *
        FROM customer_contacts
        WHERE id = ?
          AND customer_id = ?
        """,
        (
            contact_id,
            customer_id,
        ),
    ).fetchone()

    if contact is None:
        connection.close()
        abort(404)

    first_name = (
        request.form.get(
            "first_name",
            ""
        ).strip()
    )

    last_name = (
        request.form.get(
            "last_name",
            ""
        ).strip()
    )

    job_title = (
        request.form.get(
            "job_title",
            ""
        ).strip()
    )

    phone = (
        request.form.get(
            "phone",
            ""
        ).strip()
    )

    phone_type = (
        request.form.get(
            "phone_type",
            ""
        )
        .strip()
        .lower()
    )

    email = normalize_email(
        request.form.get(
            "email",
            ""
        )
    )

    errors = []

    if (
        phone_type
        and phone_type not in {
            "home",
            "mobile",
            "work",
        }
    ):
        errors.append(
            "Select a valid phone type."
        )

    if errors:
        connection.close()

        for error in errors:
            flash(
                error,
                "error",
            )

        return redirect(
            url_for(
                "admin_customer_detail",
                customer_id=customer_id,
            )
            + "#customer-contacts"
        )

    now = current_timestamp()

    connection.execute(
        """
        UPDATE customer_contacts
        SET
            first_name = ?,
            last_name = ?,
            job_title = ?,
            phone = ?,
            phone_type = ?,
            email = ?,
            updated_at = ?
        WHERE id = ?
          AND customer_id = ?
        """,
        (
            first_name or None,
            last_name or None,
            job_title or None,
            phone or None,
            phone_type or None,
            email or None,
            now,
            contact_id,
            customer_id,
        ),
    )

    refresh_customer_review_status(
        connection,
        customer_id,
    )

    connection.commit()
    connection.close()

    quickbooks_sync = {
        "attempted": False,
        "succeeded": False,
    }

    if contact["is_primary"]:
        quickbooks_sync = (
            automatically_sync_customer_to_quickbooks(
                customer_id
            )
        )


    write_audit_log(
        action="customer_contact_updated",
        category="customers",
        description=(
            "Customer contact updated: "
            f"{first_name} {last_name}."
        ),
        entity_type="customer_contact",
        entity_id=contact_id,
    )

    if (
        quickbooks_sync["attempted"]
        and not quickbooks_sync["succeeded"]
    ):
        flash(
            (
                "Contact updated in Testa, but the "
                "Primary Contact could not be updated "
                "in QuickBooks."
            ),
            "error",
        )

    else:
        flash(
            "Contact updated.",
            "success",
        )

    return redirect(
        url_for(
            "admin_customer_detail",
            customer_id=customer_id,
        )
        + "#customer-contacts"
    )


@app.route(
    "/admin/customers/<int:customer_id>/contacts/"
    "<int:contact_id>/primary",
    methods=["POST"],
)
@admin_required
def admin_customer_contact_primary(
    customer_id,
    contact_id,
):
    validate_csrf_token()

    connection = get_db_connection()

    contact = connection.execute(
        """
        SELECT *
        FROM customer_contacts
        WHERE id = ?
          AND customer_id = ?
        """,
        (
            contact_id,
            customer_id,
        ),
    ).fetchone()

    if contact is None:
        connection.close()
        abort(404)

    if not contact["is_active"]:
        connection.close()

        flash(
            (
                "Reactivate the contact before "
                "making them primary."
            ),
            "error",
        )

        return redirect(
            url_for(
                "admin_customer_detail",
                customer_id=customer_id,
            )
            + "#customer-contacts"
        )

    now = current_timestamp()

    connection.execute(
        """
        UPDATE customer_contacts
        SET
            is_primary = 0,
            updated_at = ?
        WHERE customer_id = ?
          AND is_primary = 1
        """,
        (
            now,
            customer_id,
        ),
    )

    connection.execute(
        """
        UPDATE customer_contacts
        SET
            is_primary = 1,
            updated_at = ?
        WHERE id = ?
          AND customer_id = ?
        """,
        (
            now,
            contact_id,
            customer_id,
        ),
    )

    refresh_customer_review_status(
        connection,
        customer_id,
    )

    connection.commit()
    connection.close()

    quickbooks_sync = (
        automatically_sync_customer_to_quickbooks(
            customer_id
        )
    )

    contact_name = (
        (
            f"{contact['first_name'] or ''} "
            f"{contact['last_name'] or ''}"
        ).strip()
        or "Contact"
    )

    write_audit_log(
        action="customer_primary_contact_changed",
        category="customers",
        description=(
            f"{contact_name} was made "
            "the primary customer contact."
        ),
        entity_type="customer_contact",
        entity_id=contact_id,
    )

    if (
        quickbooks_sync["attempted"]
        and not quickbooks_sync["succeeded"]
    ):
        flash(
            (
                f"{contact_name} is now the primary "
                "contact in Testa, but QuickBooks "
                "could not be updated."
            ),
            "error",
        )

    else:
        flash(
            (
                f"{contact_name} is now "
                "the primary contact."
            ),
            "success",
        )

    return redirect(
        url_for(
            "admin_customer_detail",
            customer_id=customer_id,
        )
        + "#customer-contacts"
    )


@app.route(
    "/admin/customers/<int:customer_id>/contacts/"
    "<int:contact_id>/toggle-active",
    methods=["POST"],
)
@admin_required
def admin_customer_contact_toggle_active(
    customer_id,
    contact_id,
):
    validate_csrf_token()

    connection = get_db_connection()

    contact = connection.execute(
        """
        SELECT *
        FROM customer_contacts
        WHERE id = ?
          AND customer_id = ?
        """,
        (
            contact_id,
            customer_id,
        ),
    ).fetchone()

    if contact is None:
        connection.close()
        abort(404)

    if (
        contact["is_active"]
        and contact["is_primary"]
    ):
        connection.close()

        flash(
            (
                "The primary contact cannot be "
                "deactivated. Make another contact "
                "primary first."
            ),
            "error",
        )

        return redirect(
            url_for(
                "admin_customer_detail",
                customer_id=customer_id,
            )
            + "#customer-contacts"
        )

    new_is_active = (
        0
        if contact["is_active"]
        else 1
    )

    now = current_timestamp()

    connection.execute(
        """
        UPDATE customer_contacts
        SET
            is_active = ?,
            updated_at = ?
        WHERE id = ?
          AND customer_id = ?
        """,
        (
            new_is_active,
            now,
            contact_id,
            customer_id,
        ),
    )

    refresh_customer_review_status(
        connection,
        customer_id,
    )

    connection.commit()
    connection.close()

    contact_name = (
        (
            f"{contact['first_name'] or ''} "
            f"{contact['last_name'] or ''}"
        ).strip()
        or "Contact"
    )

    write_audit_log(
        action=(
            "customer_contact_reactivated"
            if new_is_active
            else "customer_contact_deactivated"
        ),
        category="customers",
        description=(
            f"{contact_name} was "
            + (
                "reactivated."
                if new_is_active
                else "deactivated."
            )
        ),
        entity_type="customer_contact",
        entity_id=contact_id,
    )

    flash(
        (
            f"{contact_name} was "
            + (
                "reactivated."
                if new_is_active
                else "deactivated."
            )
        ),
        "success",
    )

    return redirect(
        url_for(
            "admin_customer_detail",
            customer_id=customer_id,
        )
        + "#customer-contacts"
    )

@app.route(
    "/admin/customers/<int:customer_id>/edit",
    methods=["GET", "POST"],
)
@admin_required
def admin_customer_edit(
    customer_id,
):
    connection = get_db_connection()

    customer = connection.execute(
        """
        SELECT *
        FROM customers
        WHERE id = ?
        """,
        (customer_id,),
    ).fetchone()

    if customer is None:
        connection.close()
        abort(404)

    primary_contact = connection.execute(
        """
        SELECT *
        FROM customer_contacts
        WHERE customer_id = ?
          AND is_primary = 1
        LIMIT 1
        """,
        (customer_id,),
    ).fetchone()

    salespeople = connection.execute(
        """
        SELECT
            id,
            first_name,
            last_name,
            job_title
        FROM company_personnel
        WHERE is_active = 1
          AND is_salesperson = 1
        ORDER BY
            last_name COLLATE NOCASE,
            first_name COLLATE NOCASE
        """
    ).fetchall()

    billing_customers = connection.execute(
        """
        SELECT
            customers.id,
            customers.customer_type,
            customers.display_name,
            customers.commercial_name,

            primary_contact.first_name,
            primary_contact.last_name

        FROM customers

        LEFT JOIN customer_contacts
            AS primary_contact
            ON primary_contact.customer_id
                = customers.id
           AND primary_contact.is_primary = 1

        WHERE customers.status = 'active'
          AND customers.id != ?

        ORDER BY
            COALESCE(
                customers.display_name,
                customers.commercial_name,
                primary_contact.last_name,
                primary_contact.first_name,
                ''
            ) COLLATE NOCASE
        """,
        (customer_id,),
    ).fetchall()

    parent_customers = connection.execute(
        """
        SELECT
            customers.id,
            customers.customer_type,
            customers.display_name,
            customers.commercial_name,

            primary_contact.first_name,
            primary_contact.last_name

        FROM customers

        LEFT JOIN customer_contacts
            AS primary_contact
            ON primary_contact.customer_id
                = customers.id
           AND primary_contact.is_primary = 1

        WHERE customers.status = 'active'
          AND customers.id != ?

        ORDER BY
            COALESCE(
                NULLIF(
                    customers.display_name,
                    ''
                ),
                NULLIF(
                    customers.commercial_name,
                    ''
                ),
                NULLIF(
                    TRIM(
                        COALESCE(
                            primary_contact.first_name,
                            ''
                        )
                        || ' '
                        || COALESCE(
                            primary_contact.last_name,
                            ''
                        )
                    ),
                    ''
                ),
                'Unnamed Customer'
            ) COLLATE NOCASE,
            customers.id
        """,
        (customer_id,),
    ).fetchall()

    if request.method == "POST":
        validate_csrf_token()

        customer_type = (
            request.form.get(
                "customer_type",
                ""
            )
            .strip()
            .lower()
        )

        commercial_name = (
            request.form.get(
                "commercial_name",
                ""
            ).strip()
        )

        first_name = (
            request.form.get(
                "first_name",
                ""
            ).strip()
        )

        last_name = (
            request.form.get(
                "last_name",
                ""
            ).strip()
        )

        address_line_1 = (
            request.form.get(
                "address_line_1",
                ""
            ).strip()
        )

        address_line_2 = (
            request.form.get(
                "address_line_2",
                ""
            ).strip()
        )

        city = (
            request.form.get(
                "city",
                ""
            ).strip()
        )

        state = (
            request.form.get(
                "state",
                ""
            )
            .strip()
            .upper()
        )

        postal_code = (
            request.form.get(
                "postal_code",
                ""
            ).strip()
        )

        salesperson_id = (
            request.form.get(
                "salesperson_id",
                ""
            ).strip()
        )

        is_general_contractor = (
            1
            if request.form.get(
                "is_general_contractor"
            )
            else 0
        )

        first_name = (
            request.form.get(
                "first_name",
                ""
            ).strip()
        )

        last_name = (
            request.form.get(
                "last_name",
                ""
            ).strip()
        )

        job_title = (
            request.form.get(
                "job_title",
                ""
            ).strip()
        )

        phone = (
            request.form.get(
                "phone",
                ""
            ).strip()
        )

        phone_type = (
            request.form.get(
                "phone_type",
                ""
            )
            .strip()
            .lower()
        )

        email = normalize_email(
            request.form.get(
                "email",
                ""
            )
        )

        uses_third_party_billing = (
            1
            if request.form.get(
                "uses_third_party_billing"
            )
            else 0
        )

        default_billing_customer_id = (
            request.form.get(
                "default_billing_customer_id",
                ""
            ).strip()
        )

        parent_customer_id = (
            request.form.get(
                "parent_customer_id",
                ""
            ).strip()
        )

        notes = (
            request.form.get(
                "notes",
                ""
            ).strip()
        )

        status = (
            request.form.get(
                "status",
                "active",
            )
            .strip()
            .lower()
        )

        errors = []

        if (
            customer_type
            and customer_type not in {
                "residential",
                "commercial",
            }
        ):
            errors.append(
                "Select a valid customer type."
            )

        if (
            phone_type
            and phone_type not in {
                "home",
                "mobile",
                "work",
            }
        ):
            errors.append(
                "Select a valid phone type."
            )

        if status not in {
            "active",
            "inactive",
        }:
            errors.append(
                "Select a valid customer status."
            )

        if (
            uses_third_party_billing
            and not default_billing_customer_id
        ):
            errors.append(
                (
                    "Select the default "
                    "third-party billing customer."
                )
            )

        if (
            default_billing_customer_id
            and int(
                default_billing_customer_id
            ) == customer_id
        ):
            errors.append(
                (
                    "A customer cannot be its own "
                    "billing customer."
                )
            )

        if (
            parent_customer_id
            and int(
                parent_customer_id
            ) == customer_id
        ):
            errors.append(
                (
                    "A customer cannot be its own "
                    "parent company."
                )
            )

        if parent_customer_id:
            selected_parent = (
                connection.execute(
                    """
                    SELECT id
                    FROM customers
                    WHERE id = ?
                      AND status = 'active'
                    """,
                    (
                        int(
                            parent_customer_id
                        ),
                    ),
                ).fetchone()
            )

            if selected_parent is None:
                errors.append(
                    (
                        "Select a valid parent "
                        "company."
                    )
                )

        if errors:
            connection.close()

            for error in errors:
                flash(
                    error,
                    "error",
                )

            return render_template(
                "admin_customer_edit.html",
                customer=customer,
                primary_contact=primary_contact,
                salespeople=salespeople,
                billing_customers=billing_customers,
                parent_customers=parent_customers,
            )

        now = current_timestamp()

        display_name = (
            commercial_name
            if customer_type == "commercial"
            and commercial_name
            else (
                f"{first_name} {last_name}"
            ).strip()
            or customer["display_name"]
            or None
        )

        connection.execute(
            """
            UPDATE customers
            SET
                customer_type = ?,
                commercial_name = ?,
                display_name = ?,
                is_general_contractor = ?,
                address_line_1 = ?,
                address_line_2 = ?,
                city = ?,
                state = ?,
                postal_code = ?,
                default_salesperson_id = ?,
                uses_third_party_billing = ?,
                default_billing_customer_id = ?,
                parent_customer_id = ?,
                status = ?,
                notes = ?,
                updated_at = ?
            WHERE id = ?
            """,
            (
                customer_type or None,
                (
                    commercial_name or None
                    if customer_type == "commercial"
                    else None
                ),
                display_name,
                is_general_contractor,
                address_line_1 or None,
                address_line_2 or None,
                city or None,
                state or None,
                postal_code or None,
                (
                    int(salesperson_id)
                    if salesperson_id
                    else None
                ),
                uses_third_party_billing,
                (
                    int(
                        default_billing_customer_id
                    )
                    if default_billing_customer_id
                    else None
                ),
                (
                    int(
                        parent_customer_id
                    )
                    if parent_customer_id
                    else None
                ),
                status,
                notes or None,
                now,
                customer_id,
            ),
        )

        has_contact_data = any(
            [
                first_name,
                last_name,
                job_title,
                phone,
                phone_type,
                email,
            ]
        )

        if primary_contact is not None:
            connection.execute(
                """
                UPDATE customer_contacts
                SET
                    first_name = ?,
                    last_name = ?,
                    job_title = ?,
                    phone = ?,
                    phone_type = ?,
                    email = ?,
                    updated_at = ?
                WHERE id = ?
                """,
                (
                    first_name or None,
                    last_name or None,
                    job_title or None,
                    phone or None,
                    phone_type or None,
                    email or None,
                    now,
                    primary_contact["id"],
                ),
            )

        elif has_contact_data:
            connection.execute(
                """
                INSERT INTO customer_contacts (
                    customer_id,
                    first_name,
                    last_name,
                    job_title,
                    phone,
                    phone_type,
                    email,
                    is_primary,
                    is_billing_contact,
                    is_active,
                    created_at,
                    updated_at
                )
                VALUES (
                    ?, ?, ?, ?, ?, ?, ?,
                    1, 0, 1, ?, ?
                )
                """,
                (
                    customer_id,
                    first_name or None,
                    last_name or None,
                    job_title or None,
                    phone or None,
                    phone_type or None,
                    email or None,
                    now,
                    now,
                ),
            )

        refreshed_customer = connection.execute(
            """
            SELECT *
            FROM customers
            WHERE id = ?
            """,
            (customer_id,),
        ).fetchone()

        refreshed_contact = connection.execute(
            """
            SELECT *
            FROM customer_contacts
            WHERE customer_id = ?
              AND is_primary = 1
            LIMIT 1
            """,
            (customer_id,),
        ).fetchone()

        review_issues = (
            get_customer_review_issues(
                refreshed_customer,
                refreshed_contact,
            )
        )

        review_notes = None

        if review_issues:
            review_notes = (
                "Profile may need updating. "
                "Missing: "
                + ", ".join(
                    review_issues
                )
                + "."
            )

        connection.execute(
            """
            UPDATE customers
            SET
                needs_review = ?,
                review_notes = ?,
                updated_at = ?
            WHERE id = ?
            """,
            (
                1
                if review_issues
                else 0,
                review_notes,
                now,
                customer_id,
            ),
        )

        connection.commit()
        connection.close()

        quickbooks_sync = (
            automatically_sync_customer_to_quickbooks(
                customer_id
            )
        )

        write_audit_log(
            action="customer_updated",
            category="customers",
            description=(
                f"Customer updated: "
                f"{display_name or 'Unnamed Customer'}."
            ),
            entity_type="customer",
            entity_id=customer_id,
        )

        if (
            quickbooks_sync["attempted"]
            and not quickbooks_sync["succeeded"]
        ):
            flash(
                (
                    "Customer profile updated in Testa, "
                    "but QuickBooks could not be updated. "
                    "The customer can be synchronized "
                    "again from its profile."
                ),
                "error",
            )

        else:
            flash(
                "Customer profile updated.",
                "success",
            )

        return redirect(
            url_for(
                "admin_customer_detail",
                customer_id=customer_id,
            )
        )

    connection.close()

    return render_template(
        "admin_customer_edit.html",
        customer=customer,
        primary_contact=primary_contact,
        salespeople=salespeople,
        billing_customers=billing_customers,
        parent_customers=parent_customers,
    )

# =========================================================
# WORK ORDERS
# =========================================================


@app.route(
    "/admin/work-orders"
)
@admin_required
def admin_work_orders():
    search_query = request.args.get(
        "q",
        "",
    ).strip()

    status_filter = request.args.get(
        "status",
        "active",
    ).strip().lower()

    valid_status_filters = {
        "active",
        "open",
        "scheduled",
        "in_progress",
        "completed",
        "cancelled",
        "all",
    }

    if status_filter not in valid_status_filters:
        status_filter = "active"

    connection = get_db_connection()

    where_clauses = []
    query_parameters = []

    if status_filter == "active":
        where_clauses.append(
            """
            work_orders.status IN (
                'open',
                'scheduled',
                'in_progress'
            )
            """
        )

    elif status_filter != "all":
        where_clauses.append(
            "work_orders.status = ?"
        )

        query_parameters.append(
            status_filter
        )

    if search_query:
        search_value = (
            f"%{search_query}%"
        )

        numeric_search = (
            search_query
            .upper()
            .replace("WO-", "")
            .replace("WO", "")
            .strip()
        )

        search_clauses = [
            """
            customers.display_name
                LIKE ? COLLATE NOCASE
            """,
            """
            customers.commercial_name
                LIKE ? COLLATE NOCASE
            """,
            """
            work_orders.work_order_type
                LIKE ? COLLATE NOCASE
            """,
            """
            work_orders.status
                LIKE ? COLLATE NOCASE
            """,
            """
            work_orders.scheduled_date
                LIKE ? COLLATE NOCASE
            """,
            """
            customer_contacts.first_name
                LIKE ? COLLATE NOCASE
            """,
            """
            customer_contacts.last_name
                LIKE ? COLLATE NOCASE
            """,
            """
            (
                COALESCE(
                    customer_contacts.first_name,
                    ''
                )
                || ' '
                || COALESCE(
                    customer_contacts.last_name,
                    ''
                )
            ) LIKE ? COLLATE NOCASE
            """,
        ]

        search_parameters = [
            search_value,
            search_value,
            search_value,
            search_value,
            search_value,
            search_value,
            search_value,
            search_value,
        ]

        if numeric_search.isdigit():
            search_clauses.append(
                """
                CAST(
                    work_orders.work_order_number
                    AS TEXT
                ) LIKE ?
                """
            )

            search_parameters.append(
                f"%{numeric_search}%"
            )

        where_clauses.append(
            (
                "("
                + " OR ".join(
                    search_clauses
                )
                + ")"
            )
        )

        query_parameters.extend(
            search_parameters
        )

    where_sql = ""

    if where_clauses:
        where_sql = (
            "WHERE "
            + " AND ".join(
                where_clauses
            )
        )

    work_orders = connection.execute(
        f"""
        SELECT
            work_orders.*,

            customers.display_name
                AS customer_display_name,

            customers.commercial_name
                AS customer_commercial_name,

            customer_contacts.first_name
                AS contact_first_name,

            customer_contacts.last_name
                AS contact_last_name

        FROM work_orders

        JOIN customers
            ON customers.id =
                work_orders.customer_id

        LEFT JOIN customer_contacts
            ON customer_contacts.id =
                work_orders.customer_contact_id

        {where_sql}

        ORDER BY
            CASE
                WHEN work_orders.scheduled_date IS NULL
                     OR work_orders.scheduled_date = ''
                THEN 0
                ELSE 1
            END ASC,

            work_orders.scheduled_date ASC,
            work_orders.work_order_number ASC

        LIMIT 50
        """,
        query_parameters,
    ).fetchall()

    connection.close()

    return render_template(
        "admin_work_orders.html",
        work_orders=work_orders,
        format_work_order_number=(
            format_work_order_number
        ),
        search_query=search_query,
        status_filter=status_filter,
    )

@app.route(
    "/admin/customers/<int:customer_id>/work-orders/new",
    methods=["GET", "POST"],
)
@admin_required
def admin_work_order_new(
    customer_id,
):
    connection = get_db_connection()

    customer = connection.execute(
        """
        SELECT *
        FROM customers
        WHERE id = ?
        """,
        (customer_id,),
    ).fetchone()

    if customer is None:
        connection.close()
        abort(404)

    contacts = connection.execute(
        """
        SELECT *
        FROM customer_contacts
        WHERE customer_id = ?
          AND is_active = 1
        ORDER BY
            is_primary DESC,
            last_name COLLATE NOCASE,
            first_name COLLATE NOCASE,
            id
        """,
        (customer_id,),
    ).fetchall()

    primary_contact = next(
        (
            contact
            for contact in contacts
            if contact["is_primary"]
        ),
        None,
    )

    if request.method == "POST":
        validate_csrf_token()

        contact_id = (
            request.form.get(
                "customer_contact_id",
                "",
            ).strip()
        )

        work_order_type = (
            request.form.get(
                "work_order_type",
                "",
            ).strip()
        )

        status = (
            request.form.get(
                "status",
                "open",
            )
            .strip()
            .lower()
        )

        scheduled_date = (
            request.form.get(
                "scheduled_date",
                "",
            ).strip()
        )

        project_address_line_1 = (
            request.form.get(
                "project_address_line_1",
                "",
            ).strip()
        )

        project_address_line_2 = (
            request.form.get(
                "project_address_line_2",
                "",
            ).strip()
        )

        project_city = (
            request.form.get(
                "project_city",
                "",
            ).strip()
        )

        project_state = (
            request.form.get(
                "project_state",
                "",
            )
            .strip()
            .upper()
        )

        project_postal_code = (
            request.form.get(
                "project_postal_code",
                "",
            ).strip()
        )

        work_description = (
            request.form.get(
                "work_description",
                "",
            ).strip()
        )

        scope_of_work = (
            request.form.get(
                "scope_of_work",
                "",
            ).strip()
        )

        total_onsite_hours_text = (
            request.form.get(
                "total_onsite_hours",
                "",
            ).strip()
        )

        total_travel_hours_text = (
            request.form.get(
                "total_travel_hours",
                "",
            ).strip()
        )

        subcontractor_used = (
            1
            if request.form.get(
                "subcontractor_used"
            )
            else 0
        )

        material_names = request.form.getlist(
            "material_name[]"
        )

        material_quantities = request.form.getlist(
            "material_quantity[]"
        )

        material_units = request.form.getlist(
            "material_unit[]"
        )

        material_unit_costs = request.form.getlist(
            "material_unit_cost[]"
        )

        submitted_materials = []

        material_row_count = max(
            len(material_names),
            len(material_quantities),
            len(material_units),
            len(material_unit_costs),
        )

        for material_index in range(
            material_row_count
        ):
            submitted_materials.append(
                {
                    "material_name": (
                        material_names[
                            material_index
                        ].strip()
                        if material_index
                        < len(material_names)
                        else ""
                    ),
                    "quantity": (
                        material_quantities[
                            material_index
                        ].strip()
                        if material_index
                        < len(material_quantities)
                        else ""
                    ),
                    "unit": (
                        material_units[
                            material_index
                        ].strip()
                        if material_index
                        < len(material_units)
                        else ""
                    ),
                    "unit_cost": (
                        material_unit_costs[
                            material_index
                        ].strip()
                        if material_index
                        < len(material_unit_costs)
                        else ""
                    ),
                }
            )

        internal_notes = (
            request.form.get(
                "internal_notes",
                "",
            ).strip()
        )

        errors = []

        total_onsite_hours = None
        total_travel_hours = None

        if total_onsite_hours_text:
            try:
                total_onsite_hours = float(
                    total_onsite_hours_text
                )

                if total_onsite_hours < 0:
                    raise ValueError

            except ValueError:
                errors.append(
                    (
                        "Total onsite hours must be "
                        "zero or greater."
                    )
                )

        if total_travel_hours_text:
            try:
                total_travel_hours = float(
                    total_travel_hours_text
                )

                if total_travel_hours < 0:
                    raise ValueError

            except ValueError:
                errors.append(
                    (
                        "Total travel hours must be "
                        "zero or greater."
                    )
                )

        cleaned_materials = []

        for material_index, material in enumerate(
            submitted_materials,
            start=1,
        ):
            material_name = material[
                "material_name"
            ]

            quantity_text = material[
                "quantity"
            ]

            unit = material[
                "unit"
            ]

            unit_cost_text = material[
                "unit_cost"
            ]

            row_has_data = any(
                [
                    material_name,
                    quantity_text,
                    unit,
                    unit_cost_text,
                ]
            )

            if not row_has_data:
                continue

            if not material_name:
                errors.append(
                    (
                        f"Material row {material_index} "
                        "needs a material name."
                    )
                )

                continue

            try:
                quantity = float(
                    quantity_text or 0
                )

                if quantity < 0:
                    raise ValueError

            except ValueError:
                errors.append(
                    (
                        f"Material row {material_index} "
                        "has an invalid quantity."
                    )
                )

                continue

            try:
                unit_cost = float(
                    unit_cost_text or 0
                )

                if unit_cost < 0:
                    raise ValueError

            except ValueError:
                errors.append(
                    (
                        f"Material row {material_index} "
                        "has an invalid unit cost."
                    )
                )

                continue

            cleaned_materials.append(
                {
                    "material_name": material_name,
                    "quantity": quantity,
                    "unit": unit or None,
                    "unit_cost": unit_cost,
                }
            )

        valid_statuses = {
            "open",
            "scheduled",
            "in_progress",
            "completed",
            "cancelled",
        }

        if not work_order_type:
            errors.append(
                "Work order type is required."
            )

        if status not in valid_statuses:
            errors.append(
                "Select a valid work order status."
            )

        if (
            status == "scheduled"
            and not scheduled_date
        ):
            errors.append(
                (
                    "A scheduled work order must "
                    "have a scheduled date."
                )
            )

        selected_contact = None

        if contact_id:
            selected_contact = (
                connection.execute(
                    """
                    SELECT id
                    FROM customer_contacts
                    WHERE id = ?
                      AND customer_id = ?
                      AND is_active = 1
                    """,
                    (
                        int(contact_id),
                        customer_id,
                    ),
                ).fetchone()
            )

            if selected_contact is None:
                errors.append(
                    (
                        "Select a valid active "
                        "customer contact."
                    )
                )

        if not project_address_line_1:
            errors.append(
                "Project address is required."
            )

        if not project_city:
            errors.append(
                "Project city is required."
            )

        if not project_state:
            errors.append(
                "Project state is required."
            )

        if not project_postal_code:
            errors.append(
                "Project ZIP / Postal Code is required."
            )

        if errors:
            connection.close()

            for error in errors:
                flash(
                    error,
                    "error",
                )

            return render_template(
                "admin_work_order_new.html",
                customer=customer,
                contacts=contacts,
                primary_contact=primary_contact,
                form_materials=(
                    submitted_materials
                ),
            )

        current_admin = (
            get_current_admin_user()
        )

        now = current_timestamp()

        connection.execute(
            "BEGIN IMMEDIATE"
        )

        work_order_number = (
            get_next_work_order_number(
                connection
            )
        )

        cursor = connection.execute(
            """
            INSERT INTO work_orders (
                work_order_number,
                customer_id,
                customer_contact_id,
                work_order_type,
                status,
                scheduled_date,
                project_address_line_1,
                project_address_line_2,
                project_city,
                project_state,
                project_postal_code,
                work_description,
                scope_of_work,
                total_onsite_hours,
                total_travel_hours,
                subcontractor_used,
                estimated_materials,
                internal_notes,
                source_estimate_id,
                created_by,
                created_at,
                updated_at
            )
            VALUES (
                ?, ?, ?, ?, ?, ?,
                ?, ?, ?, ?, ?,
                ?, ?, ?, ?, ?, ?, ?,
                NULL,
                ?, ?, ?
            )
            """,
            (
                work_order_number,
                customer_id,
                (
                    int(contact_id)
                    if contact_id
                    else None
                ),
                work_order_type,
                status,
                scheduled_date or None,
                project_address_line_1,
                project_address_line_2 or None,
                project_city,
                project_state,
                project_postal_code,
                work_description or None,
                scope_of_work or None,
                total_onsite_hours,
                total_travel_hours,
                subcontractor_used,
                None,
                internal_notes or None,
                (
                    current_admin["id"]
                    if current_admin
                    else None
                ),
                now,
                now,
            ),
        )

        work_order_id = cursor.lastrowid

        for display_order, material in enumerate(
            cleaned_materials
        ):
            connection.execute(
                """
                INSERT INTO work_order_materials (
                    work_order_id,
                    material_name,
                    quantity,
                    unit,
                    unit_cost,
                    display_order,
                    created_at,
                    updated_at
                )
                VALUES (
                    ?, ?, ?, ?, ?, ?, ?, ?
                )
                """,
                (
                    work_order_id,
                    material["material_name"],
                    material["quantity"],
                    material["unit"],
                    material["unit_cost"],
                    display_order,
                    now,
                    now,
                ),
            )

        connection.commit()
        connection.close()

        formatted_number = (
            format_work_order_number(
                work_order_number
            )
        )

        write_audit_log(
            action="work_order_created",
            category="work_orders",
            description=(
                f"{formatted_number} "
                "was created."
            ),
            entity_type="work_order",
            entity_id=work_order_id,
        )

        flash(
            (
                f"{formatted_number} "
                "was created successfully."
            ),
            "success",
        )

        return redirect(
            url_for(
                "admin_work_order_detail",
                work_order_id=work_order_id,
            )
        )

    connection.close()

    return render_template(
        "admin_work_order_new.html",
        customer=customer,
        contacts=contacts,
        primary_contact=primary_contact,
        form_materials=[
            {
                "material_name": "",
                "quantity": "",
                "unit": "",
                "unit_cost": "",
            }
        ],
    )

@app.route(
    "/admin/work-orders/<int:work_order_id>/pdf"
)
@admin_required
def admin_work_order_pdf(
    work_order_id,
):
    connection = get_db_connection()

    work_order = connection.execute(
        """
        SELECT
            work_orders.*,

            customers.display_name
                AS customer_display_name,

            customers.commercial_name
                AS customer_commercial_name,

            customer_contacts.first_name
                AS contact_first_name,

            customer_contacts.last_name
                AS contact_last_name,

            customer_contacts.job_title
                AS contact_job_title,

            customer_contacts.phone
                AS contact_phone,

            customer_contacts.email
                AS contact_email

        FROM work_orders

        JOIN customers
            ON customers.id =
                work_orders.customer_id

        LEFT JOIN customer_contacts
            ON customer_contacts.id =
                work_orders.customer_contact_id

        WHERE work_orders.id = ?
        """,
        (work_order_id,),
    ).fetchone()

    if work_order is None:
        connection.close()
        abort(404)

    estimated_materials = connection.execute(
        """
        SELECT *
        FROM work_order_materials
        WHERE work_order_id = ?
        ORDER BY
            display_order ASC,
            id ASC
        """,
        (work_order_id,),
    ).fetchall()

    materials_used = connection.execute(
        """
        SELECT *
        FROM work_order_materials_used
        WHERE work_order_id = ?
        ORDER BY
            display_order ASC,
            id ASC
        """,
        (work_order_id,),
    ).fetchall()

    time_entries = connection.execute(
        """
        SELECT
            work_order_time_entries.*,

            company_personnel.first_name
                AS worker_first_name,

            company_personnel.last_name
                AS worker_last_name,

            company_personnel.job_title
                AS worker_job_title

        FROM work_order_time_entries

        JOIN company_personnel
            ON company_personnel.id =
                work_order_time_entries.personnel_id

        WHERE work_order_time_entries.work_order_id = ?

        ORDER BY
            work_order_time_entries.work_date ASC,
            company_personnel.last_name
                COLLATE NOCASE,
            company_personnel.first_name
                COLLATE NOCASE,
            work_order_time_entries.id ASC
        """,
        (work_order_id,),
    ).fetchall()

    time_summary = connection.execute(
        """
        SELECT
            COALESCE(
                SUM(lunch_hours),
                0
            ) AS lunch_hours,

            COALESCE(
                SUM(total_hours),
                0
            ) AS total_hours

        FROM work_order_time_entries

        WHERE work_order_id = ?
        """,
        (work_order_id,),
    ).fetchone()

    subcontractors = connection.execute(
        """
        SELECT
            subcontractor_name,
            scope_description,
            estimated_cost,
            actual_cost,
            notes
        FROM work_order_subcontractors
        WHERE work_order_id = ?
        ORDER BY
            display_order ASC,
            id ASC
        """,
        (work_order_id,),
    ).fetchall()

    subcontractor_summary = connection.execute(
        """
        SELECT
            COALESCE(
                SUM(estimated_cost),
                0
            ) AS estimated_cost,

            COALESCE(
                SUM(actual_cost),
                0
            ) AS actual_cost

        FROM work_order_subcontractors

        WHERE work_order_id = ?
        """,
        (work_order_id,),
    ).fetchone()

    photos = connection.execute(
        """
        SELECT
            work_order_photos.*
        FROM work_order_photos
        WHERE work_order_id = ?
        ORDER BY
            created_at ASC,
            id ASC
        """,
        (work_order_id,),
    ).fetchall()

    connection.close()

    formatted_number = (
        format_work_order_number(
            work_order[
                "work_order_number"
            ]
        )
    )

    pdf_buffer = io.BytesIO()

    document = SimpleDocTemplate(
        pdf_buffer,
        pagesize=letter,
        rightMargin=36,
        leftMargin=36,
        topMargin=30,
        bottomMargin=36,
        title=(
            f"{formatted_number} - "
            "Testa Roofing"
        ),
        author="Testa Roofing",
    )

    page_width, page_height = letter

    brand_blue = colors.HexColor(
        "#33459B"
    )

    brand_gray = colors.HexColor(
        "#A7A7A7"
    )

    dark_text = colors.HexColor(
        "#18283A"
    )

    light_gray = colors.HexColor(
        "#F2F4F6"
    )

    border_gray = colors.HexColor(
        "#8A929A"
    )

    styles = getSampleStyleSheet()

    body_style = ParagraphStyle(
        "WorkOrderBody",
        parent=styles["BodyText"],
        fontName="Helvetica",
        fontSize=9,
        leading=12,
        textColor=dark_text,
        spaceAfter=0,
    )

    small_style = ParagraphStyle(
        "WorkOrderSmall",
        parent=body_style,
        fontSize=8,
        leading=10,
    )

    label_style = ParagraphStyle(
        "WorkOrderLabel",
        parent=body_style,
        fontName="Helvetica-Bold",
        fontSize=7,
        leading=9,
        textColor=colors.HexColor(
            "#66717D"
        ),
        spaceAfter=2,
    )

    value_style = ParagraphStyle(
        "WorkOrderValue",
        parent=body_style,
        fontName="Helvetica-Bold",
        fontSize=9,
        leading=11,
    )

    section_style = ParagraphStyle(
        "WorkOrderSection",
        parent=body_style,
        fontName="Helvetica-Bold",
        fontSize=10,
        leading=12,
        textColor=brand_blue,
        spaceBefore=0,
        spaceAfter=5,
    )

    right_title_style = ParagraphStyle(
        "WorkOrderRightTitle",
        parent=body_style,
        fontName="Helvetica-Bold",
        fontSize=16,
        leading=18,
        alignment=TA_RIGHT,
        textColor=dark_text,
    )

    right_number_style = ParagraphStyle(
        "WorkOrderRightNumber",
        parent=body_style,
        fontName="Helvetica-Bold",
        fontSize=13,
        leading=15,
        alignment=TA_RIGHT,
        textColor=brand_blue,
    )

    table_header_style = ParagraphStyle(
        "WorkOrderTableHeader",
        parent=body_style,
        fontName="Helvetica-Bold",
        fontSize=7,
        leading=8,
        textColor=colors.white,
    )

    table_body_style = ParagraphStyle(
        "WorkOrderTableBody",
        parent=body_style,
        fontSize=8,
        leading=9,
    )

    def pdf_text(
        value,
        fallback="—",
    ):
        if value is None:
            return fallback

        text = str(value).strip()

        if not text:
            return fallback

        return (
            text
            .replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
            .replace("\n", "<br/>")
        )

    def format_date(
        value,
    ):
        if not value:
            return "Not Scheduled"

        try:
            parsed_date = datetime.strptime(
                value,
                "%Y-%m-%d",
            )

            return parsed_date.strftime(
                "%m/%d/%Y"
            )

        except ValueError:
            return str(value)

    def section_heading(
        title,
    ):
        heading_table = Table(
            [
                [
                    Paragraph(
                        title,
                        section_style,
                    )
                ]
            ],
            colWidths=[
                7.5 * inch
            ],
        )

        heading_table.setStyle(
            TableStyle(
                [
                    (
                        "LINEBELOW",
                        (0, 0),
                        (-1, -1),
                        1,
                        brand_blue,
                    ),
                    (
                        "BOTTOMPADDING",
                        (0, 0),
                        (-1, -1),
                        4,
                    ),
                    (
                        "TOPPADDING",
                        (0, 0),
                        (-1, -1),
                        0,
                    ),
                    (
                        "LEFTPADDING",
                        (0, 0),
                        (-1, -1),
                        0,
                    ),
                    (
                        "RIGHTPADDING",
                        (0, 0),
                        (-1, -1),
                        0,
                    ),
                ]
            )
        )

        return heading_table

    def draw_footer(
        pdf_canvas,
        pdf_document,
    ):
        pdf_canvas.saveState()

        pdf_canvas.setStrokeColor(
            border_gray
        )

        pdf_canvas.line(
            36,
            25,
            page_width - 36,
            25,
        )

        pdf_canvas.setFont(
            "Helvetica",
            7,
        )

        pdf_canvas.setFillColor(
            colors.HexColor(
                "#737D87"
            )
        )

        pdf_canvas.drawString(
            36,
            14,
            (
                f"Testa Roofing  |  "
                f"{formatted_number}"
            ),
        )

        pdf_canvas.drawRightString(
            page_width - 36,
            14,
            (
                f"Page "
                f"{pdf_document.page}"
            ),
        )

        pdf_canvas.restoreState()

    story = []

    logo_path = os.path.join(
        BASE_DIR,
        "static",
        "img",
        "logo_full.png",
    )

    if os.path.exists(
        logo_path
    ):
        logo = ReportLabImage(
            logo_path,
            width=2.45 * inch,
            height=1.085 * inch,
        )

        logo.hAlign = "LEFT"

    else:
        logo = Paragraph(
            "<b>TESTA ROOFING</b>",
            section_style,
        )

    header_right = [
        Paragraph(
            "WORK ORDER",
            right_title_style,
        ),
        Paragraph(
            formatted_number,
            right_number_style,
        ),
    ]

    header_table = Table(
        [
            [
                logo,
                header_right,
            ]
        ],
        colWidths=[
            3.6 * inch,
            3.9 * inch,
        ],
        vAlign="MIDDLE",
    )

    header_table.setStyle(
        TableStyle(
            [
                (
                    "VALIGN",
                    (0, 0),
                    (-1, -1),
                    "MIDDLE",
                ),
                (
                    "LEFTPADDING",
                    (0, 0),
                    (-1, -1),
                    0,
                ),
                (
                    "RIGHTPADDING",
                    (0, 0),
                    (-1, -1),
                    0,
                ),
                (
                    "TOPPADDING",
                    (0, 0),
                    (-1, -1),
                    0,
                ),
                (
                    "BOTTOMPADDING",
                    (0, 0),
                    (-1, -1),
                    3,
                ),
                (
                    "LINEBELOW",
                    (0, 0),
                    (-1, -1),
                    1.5,
                    brand_gray,
                ),
            ]
        )
    )

    story.append(
        header_table
    )

    story.append(
        Spacer(
            1,
            10,
        )
    )

    customer_name = (
        work_order[
            "customer_display_name"
        ]
        or work_order[
            "customer_commercial_name"
        ]
        or "Unnamed Customer"
    )

    contact_name = (
        (
            f"{work_order['contact_first_name'] or ''} "
            f"{work_order['contact_last_name'] or ''}"
        ).strip()
        or "Not Assigned"
    )

    address_lines = []

    if work_order[
        "project_address_line_1"
    ]:
        address_lines.append(
            work_order[
                "project_address_line_1"
            ]
        )

    if work_order[
        "project_address_line_2"
    ]:
        address_lines.append(
            work_order[
                "project_address_line_2"
            ]
        )

    city_state_zip = " ".join(
        part
        for part in [
            (
                (
                    f"{work_order['project_city']},"
                )
                if work_order[
                    "project_city"
                ]
                else ""
            ),
            (
                work_order[
                    "project_state"
                ]
                or ""
            ),
            (
                work_order[
                    "project_postal_code"
                ]
                or ""
            ),
        ]
        if part
    )

    if city_state_zip:
        address_lines.append(
            city_state_zip
        )

    project_address = (
        "<br/>".join(
            pdf_text(
                line,
                "",
            )
            for line in address_lines
        )
        or "Not Entered"
    )

    customer_information = [
        [
            Paragraph(
                "CUSTOMER / PROJECT",
                section_style,
            )
        ],
        [
            Paragraph(
                "CUSTOMER",
                label_style,
            )
        ],
        [
            Paragraph(
                pdf_text(
                    customer_name
                ),
                value_style,
            )
        ],
        [
            Paragraph(
                "CONTACT",
                label_style,
            )
        ],
        [
            Paragraph(
                pdf_text(
                    contact_name
                ),
                value_style,
            )
        ],
        [
            Paragraph(
                "PHONE",
                label_style,
            )
        ],
        [
            Paragraph(
                pdf_text(
                    work_order[
                        "contact_phone"
                    ]
                ),
                value_style,
            )
        ],
        [
            Paragraph(
                "EMAIL",
                label_style,
            )
        ],
        [
            Paragraph(
                pdf_text(
                    work_order[
                        "contact_email"
                    ]
                ),
                small_style,
            )
        ],
        [
            Paragraph(
                "PROJECT / SERVICE ADDRESS",
                label_style,
            )
        ],
        [
            Paragraph(
                project_address,
                value_style,
            )
        ],
    ]

    work_order_information = [
        [
            Paragraph(
                "WORK ORDER INFORMATION",
                section_style,
            )
        ],
        [
            Paragraph(
                "TYPE",
                label_style,
            )
        ],
        [
            Paragraph(
                pdf_text(
                    work_order[
                        "work_order_type"
                    ]
                ),
                value_style,
            )
        ],
        [
            Paragraph(
                "STATUS",
                label_style,
            )
        ],
        [
            Paragraph(
                pdf_text(
                    (
                        work_order[
                            "status"
                        ]
                        or ""
                    )
                    .replace(
                        "_",
                        " ",
                    )
                    .title()
                ),
                value_style,
            )
        ],
        [
            Paragraph(
                "SCHEDULED DATE",
                label_style,
            )
        ],
        [
            Paragraph(
                format_date(
                    work_order[
                        "scheduled_date"
                    ]
                ),
                value_style,
            )
        ],
    ]

    customer_table = Table(
        customer_information,
        colWidths=[
            3.55 * inch
        ],
    )

    work_order_table = Table(
        work_order_information,
        colWidths=[
            3.55 * inch
        ],
    )

    for info_table in (
        customer_table,
        work_order_table,
    ):
        info_table.setStyle(
            TableStyle(
                [
                    (
                        "BOX",
                        (0, 0),
                        (-1, -1),
                        0.75,
                        border_gray,
                    ),
                    (
                        "BACKGROUND",
                        (0, 0),
                        (-1, 0),
                        light_gray,
                    ),
                    (
                        "LEFTPADDING",
                        (0, 0),
                        (-1, -1),
                        9,
                    ),
                    (
                        "RIGHTPADDING",
                        (0, 0),
                        (-1, -1),
                        9,
                    ),
                    (
                        "TOPPADDING",
                        (0, 0),
                        (-1, -1),
                        3,
                    ),
                    (
                        "BOTTOMPADDING",
                        (0, 0),
                        (-1, -1),
                        3,
                    ),
                ]
            )
        )

    info_grid = Table(
        [
            [
                customer_table,
                work_order_table,
            ]
        ],
        colWidths=[
            3.65 * inch,
            3.65 * inch,
        ],
    )

    info_grid.setStyle(
        TableStyle(
            [
                (
                    "VALIGN",
                    (0, 0),
                    (-1, -1),
                    "TOP",
                ),
                (
                    "LEFTPADDING",
                    (0, 0),
                    (-1, -1),
                    0,
                ),
                (
                    "RIGHTPADDING",
                    (0, 0),
                    (0, 0),
                    5,
                ),
                (
                    "LEFTPADDING",
                    (1, 0),
                    (1, 0),
                    5,
                ),
                (
                    "RIGHTPADDING",
                    (1, 0),
                    (1, 0),
                    0,
                ),
                (
                    "TOPPADDING",
                    (0, 0),
                    (-1, -1),
                    0,
                ),
                (
                    "BOTTOMPADDING",
                    (0, 0),
                    (-1, -1),
                    0,
                ),
            ]
        )
    )

    story.append(
        info_grid
    )

    story.append(
        Spacer(
            1,
            11,
        )
    )

    story.append(
        section_heading(
            "WORK DESCRIPTION / NOTES"
        )
    )

    story.append(
        Paragraph(
            pdf_text(
                work_order[
                    "work_description"
                ],
                "None entered.",
            ),
            body_style,
        )
    )

    story.append(
        Spacer(
            1,
            10,
        )
    )

    story.append(
        section_heading(
            "SCOPE OF WORK"
        )
    )

    story.append(
        Paragraph(
            pdf_text(
                work_order[
                    "scope_of_work"
                ],
                "None entered.",
            ),
            body_style,
        )
    )

    story.append(
        Spacer(
            1,
            10,
        )
    )

    story.append(
        section_heading(
            "ESTIMATED TIME"
        )
    )

    estimated_onsite_hours = (
        work_order[
            "total_onsite_hours"
        ]
    )

    estimated_travel_hours = (
        work_order[
            "total_travel_hours"
        ]
    )

    estimated_time_data = [
        [
            Paragraph(
                "ONSITE HOURS",
                label_style,
            ),
            Paragraph(
                "TRAVEL HOURS",
                label_style,
            ),
        ],
        [
            Paragraph(
                (
                    f"{estimated_onsite_hours:.2f}"
                    if estimated_onsite_hours
                    is not None
                    else "Not Entered"
                ),
                value_style,
            ),
            Paragraph(
                (
                    f"{estimated_travel_hours:.2f}"
                    if estimated_travel_hours
                    is not None
                    else "Not Entered"
                ),
                value_style,
            ),
        ],
    ]

    estimated_time_table = Table(
        estimated_time_data,
        colWidths=[
            3.75 * inch,
            3.75 * inch,
        ],
    )

    estimated_time_table.setStyle(
        TableStyle(
            [
                (
                    "BOX",
                    (0, 0),
                    (-1, -1),
                    0.75,
                    border_gray,
                ),
                (
                    "INNERGRID",
                    (0, 0),
                    (-1, -1),
                    0.5,
                    border_gray,
                ),
                (
                    "BACKGROUND",
                    (0, 0),
                    (-1, 0),
                    light_gray,
                ),
                (
                    "ALIGN",
                    (0, 0),
                    (-1, -1),
                    "CENTER",
                ),
                (
                    "VALIGN",
                    (0, 0),
                    (-1, -1),
                    "MIDDLE",
                ),
                (
                    "TOPPADDING",
                    (0, 0),
                    (-1, -1),
                    5,
                ),
                (
                    "BOTTOMPADDING",
                    (0, 0),
                    (-1, -1),
                    5,
                ),
            ]
        )
    )

    story.append(
        estimated_time_table
    )

    story.append(
        Spacer(
            1,
            10,
        )
    )

    story.append(
        section_heading(
            "ESTIMATED MATERIALS"
        )
    )

    estimated_material_data = [
        [
            Paragraph(
                "MATERIAL",
                table_header_style,
            ),
            Paragraph(
                "QTY",
                table_header_style,
            ),
            Paragraph(
                "UNIT",
                table_header_style,
            ),
            Paragraph(
                "UNIT COST",
                table_header_style,
            ),
            Paragraph(
                "TOTAL",
                table_header_style,
            ),
        ]
    ]

    estimated_material_total = 0.0

    for material in estimated_materials:
        line_total = (
            material[
                "quantity"
            ]
            * material[
                "unit_cost"
            ]
        )

        estimated_material_total += (
            line_total
        )

        estimated_material_data.append(
            [
                Paragraph(
                    pdf_text(
                        material[
                            "material_name"
                        ]
                    ),
                    table_body_style,
                ),
                Paragraph(
                    f"{material['quantity']:g}",
                    table_body_style,
                ),
                Paragraph(
                    pdf_text(
                        material[
                            "unit"
                        ]
                    ),
                    table_body_style,
                ),
                Paragraph(
                    (
                        f"${material['unit_cost']:.2f}"
                    ),
                    table_body_style,
                ),
                Paragraph(
                    (
                        f"${line_total:.2f}"
                    ),
                    table_body_style,
                ),
            ]
        )

    if not estimated_materials:
        estimated_material_data.append(
            [
                Paragraph(
                    "No estimated materials entered.",
                    table_body_style,
                ),
                "",
                "",
                "",
                "",
            ]
        )

    estimated_material_data.append(
        [
            "",
            "",
            "",
            Paragraph(
                "<b>ESTIMATED TOTAL</b>",
                table_body_style,
            ),
            Paragraph(
                (
                    f"<b>${estimated_material_total:.2f}</b>"
                ),
                table_body_style,
            ),
        ]
    )

    estimated_material_table = Table(
        estimated_material_data,
        colWidths=[
            3.15 * inch,
            0.65 * inch,
            0.85 * inch,
            1.15 * inch,
            1.15 * inch,
        ],
        repeatRows=1,
    )

    estimated_material_table.setStyle(
        TableStyle(
            [
                (
                    "BACKGROUND",
                    (0, 0),
                    (-1, 0),
                    brand_blue,
                ),
                (
                    "BOX",
                    (0, 0),
                    (-1, -1),
                    0.75,
                    border_gray,
                ),
                (
                    "INNERGRID",
                    (0, 0),
                    (-1, -2),
                    0.4,
                    border_gray,
                ),
                (
                    "BACKGROUND",
                    (0, -1),
                    (-1, -1),
                    light_gray,
                ),
                (
                    "VALIGN",
                    (0, 0),
                    (-1, -1),
                    "MIDDLE",
                ),
                (
                    "ALIGN",
                    (1, 1),
                    (-1, -1),
                    "RIGHT",
                ),
                (
                    "TOPPADDING",
                    (0, 0),
                    (-1, -1),
                    4,
                ),
                (
                    "BOTTOMPADDING",
                    (0, 0),
                    (-1, -1),
                    4,
                ),
            ]
        )
    )

    story.append(
        estimated_material_table
    )

    # =====================================================
    # PAGE 2 — TIMESHEET
    # =====================================================

    story.append(
        PageBreak()
    )

    story.append(
        section_heading(
            (
                f"TIMESHEET — "
                f"{formatted_number}"
            )
        )
    )

    story.append(
        Spacer(
            1,
            8,
        )
    )

    timesheet_data = [
        [
            Paragraph(
                "DATE",
                table_header_style,
            ),
            Paragraph(
                "WORKER",
                table_header_style,
            ),
            Paragraph(
                "TIME IN",
                table_header_style,
            ),
            Paragraph(
                "TIME OUT",
                table_header_style,
            ),
            Paragraph(
                "LUNCH",
                table_header_style,
            ),
            Paragraph(
                "TOTAL HOURS",
                table_header_style,
            ),
            Paragraph(
                "NOTES",
                table_header_style,
            ),
        ]
    ]

    for entry in time_entries:
        worker_name = (
            f"{entry['worker_first_name']} "
            f"{entry['worker_last_name']}"
        ).strip()

        timesheet_data.append(
            [
                Paragraph(
                    format_date(
                        entry[
                            "work_date"
                        ]
                    ),
                    table_body_style,
                ),
                Paragraph(
                    pdf_text(
                        worker_name
                    ),
                    table_body_style,
                ),
                Paragraph(
                    pdf_text(
                        format_work_order_clock_time(
                            entry[
                                "time_in"
                            ]
                        ),
                        "",
                    ),
                    table_body_style,
                ),
                Paragraph(
                    pdf_text(
                        format_work_order_clock_time(
                            entry[
                                "time_out"
                            ]
                        ),
                        "",
                    ),
                    table_body_style,
                ),
                Paragraph(
                    (
                        "YES"
                        if entry["lunch_hours"] > 0
                        else ""
                    ),
                    table_body_style,
                ),
                Paragraph(
                    (
                        f"{entry['total_hours']:.2f}"
                    ),
                    table_body_style,
                ),
                Paragraph(
                    pdf_text(
                        entry[
                            "notes"
                        ],
                        "",
                    ),
                    table_body_style,
                ),
            ]
        )

    timesheet_target_rows = 31

    timesheet_blank_rows = max(
        0,
        timesheet_target_rows
        - len(time_entries),
    )

    for _ in range(
        timesheet_blank_rows
    ):
        timesheet_data.append(
            [
                "",
                "",
                "",
                "",
                "",
                "",
                "",
            ]
        )

    timesheet_data.append(
        [
            "",
            "",
            "",
            "",
            Paragraph(
                "TOTAL HOURS:",
                table_header_style,
            ),
            Paragraph(
                (
                    f"{time_summary['total_hours']:.2f}"
                ),
                table_header_style,
            ),
            "",
        ]
    )

    timesheet_table = Table(
        timesheet_data,
        colWidths=[
            0.75 * inch,
            1.35 * inch,
            0.75 * inch,
            0.75 * inch,
            0.55 * inch,
            0.75 * inch,
            1.95 * inch,
        ],
        repeatRows=1,
    )

    timesheet_table.setStyle(
        TableStyle(
            [
                (
                    "BACKGROUND",
                    (0, 0),
                    (-1, 0),
                    brand_blue,
                ),
                (
                    "BACKGROUND",
                    (4, -1),
                    (5, -1),
                    brand_blue,
                ),
                (
                    "BOX",
                    (0, 0),
                    (-1, -1),
                    0.9,
                    border_gray,
                ),
                (
                    "INNERGRID",
                    (0, 0),
                    (-1, -1),
                    0.6,
                    border_gray,
                ),
                (
                    "VALIGN",
                    (0, 0),
                    (-1, -1),
                    "MIDDLE",
                ),
                (
                    "ALIGN",
                    (4, 1),
                    (5, -1),
                    "RIGHT",
                ),
                (
                    "TOPPADDING",
                    (0, 0),
                    (-1, -1),
                    4,
                ),
                (
                    "BOTTOMPADDING",
                    (0, 0),
                    (-1, -1),
                    4,
                ),
            ]
        )
    )

    story.append(
        timesheet_table
    )

    # =====================================================
    # PAGE 3 — MATERIALS USED
    # =====================================================

    story.append(
        PageBreak()
    )

    story.append(
        section_heading(
            (
                f"MATERIALS USED — "
                f"{formatted_number}"
            )
        )
    )

    story.append(
        Spacer(
            1,
            8,
        )
    )

    material_used_data = [
        [
            Paragraph(
                "INVOICE #",
                table_header_style,
            ),
            Paragraph(
                "MATERIAL",
                table_header_style,
            ),
            Paragraph(
                "QTY",
                table_header_style,
            ),
            Paragraph(
                "UNIT",
                table_header_style,
            ),
            Paragraph(
                "UNIT COST",
                table_header_style,
            ),
            Paragraph(
                "TOTAL",
                table_header_style,
            ),
        ]
    ]

    for material in materials_used:
        line_total = (
            material[
                "quantity"
            ]
            * material[
                "unit_cost"
            ]
        )

        material_used_data.append(
            [
                Paragraph(
                    pdf_text(
                        material[
                            "invoice_number"
                        ]
                    ),
                    table_body_style,
                ),
                Paragraph(
                    pdf_text(
                        material[
                            "material_name"
                        ]
                    ),
                    table_body_style,
                ),
                Paragraph(
                    f"{material['quantity']:g}",
                    table_body_style,
                ),
                Paragraph(
                    pdf_text(
                        material[
                            "unit"
                        ]
                    ),
                    table_body_style,
                ),
                Paragraph(
                    (
                        f"${material['unit_cost']:.2f}"
                    ),
                    table_body_style,
                ),
                Paragraph(
                    (
                        f"${line_total:.2f}"
                    ),
                    table_body_style,
                ),
            ]
        )

    material_used_target_rows = 31

    material_used_blank_rows = max(
        0,
        material_used_target_rows
        - len(materials_used),
    )

    for _ in range(
        material_used_blank_rows
    ):
        material_used_data.append(
            [
                "",
                "",
                "",
                "",
                "",
                "",
            ]
        )

    total_material_cost = sum(
        (
            material["quantity"]
            * material["unit_cost"]
        )
        for material in materials_used
    )

    material_used_data.append(
        [
            "",
            "",
            "",
            "",
            Paragraph(
                "TOTAL MATERIAL COST:",
                table_header_style,
            ),
            Paragraph(
                f"${total_material_cost:.2f}",
                table_header_style,
            ),
        ]
    )

    materials_used_table = Table(
        material_used_data,
        colWidths=[
            1.15 * inch,
            2.8 * inch,
            0.6 * inch,
            0.8 * inch,
            1.05 * inch,
            1.1 * inch,
        ],
        repeatRows=1,
    )

    materials_used_table.setStyle(
        TableStyle(
            [
                (
                    "BACKGROUND",
                    (0, 0),
                    (-1, 0),
                    brand_blue,
                ),
                (
                    "BACKGROUND",
                    (4, -1),
                    (5, -1),
                    brand_blue,
                ),
                (
                    "BOX",
                    (0, 0),
                    (-1, -1),
                    0.9,
                    border_gray,
                ),
                (
                    "INNERGRID",
                    (0, 0),
                    (-1, -1),
                    0.6,
                    border_gray,
                ),
                (
                    "VALIGN",
                    (0, 0),
                    (-1, -1),
                    "MIDDLE",
                ),
                (
                    "ALIGN",
                    (2, 1),
                    (-1, -1),
                    "RIGHT",
                ),
                (
                    "TOPPADDING",
                    (0, 0),
                    (-1, -1),
                    4,
                ),
                (
                    "BOTTOMPADDING",
                    (0, 0),
                    (-1, -1),
                    4,
                ),
            ]
        )
    )

    story.append(
        materials_used_table
    )

    # =====================================================
    # SUBCONTRACTOR LABOR
    # =====================================================

    if work_order["subcontractor_used"]:
        story.append(
            PageBreak()
        )

        story.append(
            section_heading(
                (
                    "SUBCONTRACTOR LABOR - "
                    f"{formatted_number}"
                )
            )
        )

        story.append(
            Spacer(
                1,
                8,
            )
        )

        subcontractor_data = [
            [
                Paragraph(
                    "SUBCONTRACTOR",
                    table_header_style,
                ),
                Paragraph(
                    "SCOPE / DESCRIPTION",
                    table_header_style,
                ),
                Paragraph(
                    "EST. COST",
                    table_header_style,
                ),
                Paragraph(
                    "ACTUAL COST",
                    table_header_style,
                ),
                Paragraph(
                    "NOTES",
                    table_header_style,
                ),
            ]
        ]

        for subcontractor in subcontractors:
            estimated_cost = (
                subcontractor[
                    "estimated_cost"
                ]
            )

            actual_cost = (
                subcontractor[
                    "actual_cost"
                ]
            )

            subcontractor_data.append(
                [
                    Paragraph(
                        pdf_text(
                            subcontractor[
                                "subcontractor_name"
                            ]
                        ),
                        table_body_style,
                    ),
                    Paragraph(
                        pdf_text(
                            subcontractor[
                                "scope_description"
                            ]
                        ),
                        table_body_style,
                    ),
                    Paragraph(
                        (
                            f"${estimated_cost:.2f}"
                            if estimated_cost
                            is not None
                            else ""
                        ),
                        table_body_style,
                    ),
                    Paragraph(
                        (
                            f"${actual_cost:.2f}"
                            if actual_cost
                            is not None
                            else ""
                        ),
                        table_body_style,
                    ),
                    Paragraph(
                        pdf_text(
                            subcontractor[
                                "notes"
                            ]
                        ),
                        table_body_style,
                    ),
                ]
            )

        if not subcontractors:
            subcontractor_data.append(
                [
                    "",
                    Paragraph(
                        (
                            "No subcontractor labor "
                            "has been entered."
                        ),
                        table_body_style,
                    ),
                    "",
                    "",
                    "",
                ]
            )

        subcontractor_data.append(
            [
                "",
                Paragraph(
                    "TOTAL SUBCONTRACTOR COST:",
                    table_header_style,
                ),
                Paragraph(
                    (
                        f"${subcontractor_summary['estimated_cost']:.2f}"
                    ),
                    table_header_style,
                ),
                Paragraph(
                    (
                        f"${subcontractor_summary['actual_cost']:.2f}"
                    ),
                    table_header_style,
                ),
                "",
            ]
        )

        subcontractor_table = Table(
            subcontractor_data,
            colWidths=[
                1.45 * inch,
                2.15 * inch,
                0.95 * inch,
                0.95 * inch,
                2.0 * inch,
            ],
            repeatRows=1,
        )

        subcontractor_table.setStyle(
            TableStyle(
                [
                    (
                        "BACKGROUND",
                        (0, 0),
                        (-1, 0),
                        brand_blue,
                    ),
                    (
                        "BACKGROUND",
                        (1, -1),
                        (3, -1),
                        brand_blue,
                    ),
                    (
                        "BOX",
                        (0, 0),
                        (-1, -1),
                        0.9,
                        border_gray,
                    ),
                    (
                        "INNERGRID",
                        (0, 0),
                        (-1, -1),
                        0.6,
                        border_gray,
                    ),
                    (
                        "VALIGN",
                        (0, 0),
                        (-1, -1),
                        "TOP",
                    ),
                    (
                        "ALIGN",
                        (2, 1),
                        (3, -1),
                        "RIGHT",
                    ),
                    (
                        "TOPPADDING",
                        (0, 0),
                        (-1, -1),
                        5,
                    ),
                    (
                        "BOTTOMPADDING",
                        (0, 0),
                        (-1, -1),
                        5,
                    ),
                ]
            )
        )

        story.append(
            subcontractor_table
        )

    # =====================================================
    # PAGE 4+ — PHOTOGRAPHS
    # =====================================================

    if photos:
        story.append(
            PageBreak()
        )

        photo_directory = (
            get_work_order_photo_directory(
                work_order_id
            )
        )

        valid_photo_items = []

        for photo_index, photo in enumerate(
            photos,
            start=1,
        ):
            photo_path = os.path.join(
                photo_directory,
                photo[
                    "filename"
                ],
            )

            if not os.path.exists(
                photo_path
            ):
                continue

            try:
                with Image.open(
                    photo_path
                ) as photo_image:
                    image_width, image_height = (
                        photo_image.size
                    )

            except (
                OSError,
                UnidentifiedImageError,
            ):
                continue

            valid_photo_items.append(
                {
                    "photo": photo,
                    "photo_number": photo_index,
                    "photo_path": photo_path,
                    "image_width": image_width,
                    "image_height": image_height,
                }
            )

        photos_per_page = 8

        for page_start in range(
            0,
            len(valid_photo_items),
            photos_per_page,
        ):
            if page_start > 0:
                story.append(
                    PageBreak()
                )

            story.append(
                section_heading(
                    (
                        "WORK ORDER PHOTOGRAPHS — "
                        f"{formatted_number}"
                    )
                )
            )

            story.append(
                Spacer(
                    1,
                    8,
                )
            )

            page_photos = (
                valid_photo_items[
                    page_start:
                    page_start
                    + photos_per_page
                ]
            )

            photo_cells = []

            photo_cell_width = (
                3.55 * inch
            )

            photo_cell_height = (
                1.68 * inch
            )

            caption_height = (
                0.28 * inch
            )

            image_area_width = (
                3.30 * inch
            )

            image_area_height = (
                1.25 * inch
            )

            for photo_item in page_photos:
                image_width = (
                    photo_item[
                        "image_width"
                    ]
                )

                image_height = (
                    photo_item[
                        "image_height"
                    ]
                )

                scale = min(
                    image_area_width
                    / image_width,
                    image_area_height
                    / image_height,
                )

                display_width = (
                    image_width
                    * scale
                )

                display_height = (
                    image_height
                    * scale
                )

                photo_element = (
                    ReportLabImage(
                        photo_item[
                            "photo_path"
                        ],
                        width=display_width,
                        height=display_height,
                    )
                )

                photo_element.hAlign = (
                    "CENTER"
                )

                caption_text = (
                    f"Photo "
                    f"{photo_item['photo_number']}"
                )

                photo_record = (
                    photo_item[
                        "photo"
                    ]
                )

                if photo_record[
                    "created_at"
                ]:
                    caption_text += (
                        "  |  "
                        f"{photo_record['created_at']}"
                    )

                photo_cell = Table(
                    [
                        [
                            photo_element
                        ],
                        [
                            Paragraph(
                                caption_text,
                                small_style,
                            )
                        ],
                    ],
                    colWidths=[
                        photo_cell_width
                    ],
                    rowHeights=[
                        photo_cell_height
                        - caption_height,
                        caption_height,
                    ],
                )

                photo_cell.setStyle(
                    TableStyle(
                        [
                            (
                                "BOX",
                                (0, 0),
                                (-1, -1),
                                0.6,
                                border_gray,
                            ),
                            (
                                "VALIGN",
                                (0, 0),
                                (0, 0),
                                "MIDDLE",
                            ),
                            (
                                "ALIGN",
                                (0, 0),
                                (0, 0),
                                "CENTER",
                            ),
                            (
                                "VALIGN",
                                (0, 1),
                                (0, 1),
                                "MIDDLE",
                            ),
                            (
                                "ALIGN",
                                (0, 1),
                                (0, 1),
                                "CENTER",
                            ),
                            (
                                "BACKGROUND",
                                (0, 1),
                                (0, 1),
                                light_gray,
                            ),
                            (
                                "LEFTPADDING",
                                (0, 0),
                                (-1, -1),
                                4,
                            ),
                            (
                                "RIGHTPADDING",
                                (0, 0),
                                (-1, -1),
                                4,
                            ),
                            (
                                "TOPPADDING",
                                (0, 0),
                                (-1, -1),
                                4,
                            ),
                            (
                                "BOTTOMPADDING",
                                (0, 0),
                                (-1, -1),
                                4,
                            ),
                        ]
                    )
                )

                photo_cells.append(
                    photo_cell
                )

            photo_rows = []

            for photo_index in range(
                0,
                len(photo_cells),
                2,
            ):
                left_photo = (
                    photo_cells[
                        photo_index
                    ]
                )

                if (
                    photo_index + 1
                    < len(photo_cells)
                ):
                    right_photo = (
                        photo_cells[
                            photo_index + 1
                        ]
                    )

                else:
                    right_photo = ""

                photo_rows.append(
                    [
                        left_photo,
                        right_photo,
                    ]
                )

            while len(
                photo_rows
            ) < 4:
                photo_rows.append(
                    [
                        "",
                        "",
                    ]
                )

            photo_grid = Table(
                photo_rows,
                colWidths=[
                    3.65 * inch,
                    3.65 * inch,
                ],
                rowHeights=[
                    1.75 * inch,
                    1.75 * inch,
                    1.75 * inch,
                    1.75 * inch,
                ],
            )

            photo_grid.setStyle(
                TableStyle(
                    [
                        (
                            "VALIGN",
                            (0, 0),
                            (-1, -1),
                            "MIDDLE",
                        ),
                        (
                            "ALIGN",
                            (0, 0),
                            (-1, -1),
                            "CENTER",
                        ),
                        (
                            "LEFTPADDING",
                            (0, 0),
                            (-1, -1),
                            3,
                        ),
                        (
                            "RIGHTPADDING",
                            (0, 0),
                            (-1, -1),
                            3,
                        ),
                        (
                            "TOPPADDING",
                            (0, 0),
                            (-1, -1),
                            3,
                        ),
                        (
                            "BOTTOMPADDING",
                            (0, 0),
                            (-1, -1),
                            3,
                        ),
                    ]
                )
            )

            story.append(
                photo_grid
            )

    # =====================================================
    # FINAL PAGE - TECHNICIAN NOTES
    # =====================================================

    story.append(
        PageBreak()
    )

    story.append(
        section_heading(
            (
                "TECHNICIAN NOTES - "
                f"{formatted_number}"
            )
        )
    )

    story.append(
        Spacer(
            1,
            8,
        )
    )

    technician_notes_header = Table(
        [
            [
                Paragraph(
                    "<b>TECHNICIAN:</b>",
                    small_style,
                ),
                "",
            ]
        ],
        colWidths=[
            0.8 * inch,
            6.7 * inch,
        ],
        rowHeights=[
            0.35 * inch,
        ],
    )

    technician_notes_header.setStyle(
        TableStyle(
            [
                (
                    "LINEBELOW",
                    (1, 0),
                    (1, 0),
                    0.6,
                    border_gray,
                ),
                (
                    "VALIGN",
                    (0, 0),
                    (-1, -1),
                    "BOTTOM",
                ),
                (
                    "LEFTPADDING",
                    (0, 0),
                    (-1, -1),
                    0,
                ),
                (
                    "RIGHTPADDING",
                    (0, 0),
                    (-1, -1),
                    4,
                ),
                (
                    "TOPPADDING",
                    (0, 0),
                    (-1, -1),
                    0,
                ),
                (
                    "BOTTOMPADDING",
                    (0, 0),
                    (-1, -1),
                    2,
                ),
            ]
        )
    )

    story.append(
        technician_notes_header
    )

    story.append(
        Spacer(
            1,
            8,
        )
    )

    technician_notes_lines = [
        [
            Paragraph(
                "DATE",
                label_style,
            ),
            Paragraph(
                "TECHNICIAN NOTES",
                label_style,
            ),
        ]
    ]

    technician_notes_lines.extend(
        [
            [
                "",
                "",
            ]
            for _ in range(25)
        ]
    )

    technician_notes_table = Table(
        technician_notes_lines,
        colWidths=[
            1.0 * inch,
            6.5 * inch,
        ],
        rowHeights=[
            0.25 * inch
        ] + [
            0.29 * inch
        ] * 25,
    )

    technician_notes_table.setStyle(
        TableStyle(
            [
                (
                    "BACKGROUND",
                    (0, 0),
                    (-1, 0),
                    light_gray,
                ),
                (
                    "BOX",
                    (0, 0),
                    (-1, -1),
                    0.6,
                    border_gray,
                ),
                (
                    "LINEBELOW",
                    (0, 0),
                    (-1, -1),
                    0.5,
                    border_gray,
                ),
                (
                    "LINEAFTER",
                    (0, 0),
                    (0, -1),
                    0.5,
                    border_gray,
                ),
                (
                    "VALIGN",
                    (0, 0),
                    (-1, -1),
                    "MIDDLE",
                ),
                (
                    "LEFTPADDING",
                    (0, 0),
                    (-1, -1),
                    5,
                ),
                (
                    "RIGHTPADDING",
                    (0, 0),
                    (-1, -1),
                    5,
                ),
                (
                    "TOPPADDING",
                    (0, 0),
                    (-1, -1),
                    0,
                ),
                (
                    "BOTTOMPADDING",
                    (0, 0),
                    (-1, -1),
                    0,
                ),
            ]
        )
    )

    story.append(
        technician_notes_table
    )

    document.build(
        story,
        onFirstPage=draw_footer,
        onLaterPages=draw_footer,
    )

    pdf_buffer.seek(0)

    return Response(
        pdf_buffer.getvalue(),
        mimetype="application/pdf",
        headers={
            "Content-Disposition": (
                "inline; "
                f'filename="{formatted_number}.pdf"'
            ),
        },
    )

@app.route(
    "/admin/work-orders/<int:work_order_id>"
)
@admin_required
def admin_work_order_detail(
    work_order_id,
):
    connection = get_db_connection()

    work_order = connection.execute(
        """
        SELECT
            work_orders.*,

            customers.display_name
                AS customer_display_name,

            customers.commercial_name
                AS customer_commercial_name,

            customer_contacts.first_name
                AS contact_first_name,

            customer_contacts.last_name
                AS contact_last_name,

            customer_contacts.job_title
                AS contact_job_title,

            customer_contacts.phone
                AS contact_phone,

            customer_contacts.email
                AS contact_email,

            admin_users.first_name
                AS created_by_first_name,

            admin_users.last_name
                AS created_by_last_name

        FROM work_orders

        JOIN customers
            ON customers.id =
                work_orders.customer_id

        LEFT JOIN customer_contacts
            ON customer_contacts.id =
                work_orders.customer_contact_id

        LEFT JOIN admin_users
            ON admin_users.id =
                work_orders.created_by

        WHERE work_orders.id = ?
        """,
        (work_order_id,),
    ).fetchone()

    materials = connection.execute(
        """
        SELECT *
        FROM work_order_materials
        WHERE work_order_id = ?
        ORDER BY
            display_order ASC,
            id ASC
        """,
        (work_order_id,),
    ).fetchall()

    unplanned_materials = connection.execute(
        """
        SELECT *
        FROM work_order_unplanned_materials
        WHERE work_order_id = ?
        ORDER BY
            display_order ASC,
            id ASC
        """,
        (work_order_id,),
    ).fetchall()

    subcontractors = connection.execute(
        """
        SELECT *
        FROM work_order_subcontractors
        WHERE work_order_id = ?
        ORDER BY
            display_order ASC,
            id ASC
        """,
        (work_order_id,),
    ).fetchall()

    subcontractor_summary = connection.execute(
        """
        SELECT
            COALESCE(
                SUM(estimated_cost),
                0
            ) AS estimated_cost,

            COALESCE(
                SUM(actual_cost),
                0
            ) AS actual_cost

        FROM work_order_subcontractors

        WHERE work_order_id = ?
        """,
        (work_order_id,),
    ).fetchone()

    materials_used = connection.execute(
        """
        SELECT *
        FROM work_order_materials_used
        WHERE work_order_id = ?
        ORDER BY
            estimated_material_id ASC,
            display_order ASC,
            id ASC
        """,
        (work_order_id,),
    ).fetchall()

    material_purchase_totals = {}
    unplanned_material_purchase_totals = {}

    for material_used in materials_used:
        purchase_total = (
            float(material_used["quantity"])
            * float(material_used["unit_cost"])
        )

        estimated_material_id = material_used[
            "estimated_material_id"
        ]

        if estimated_material_id is not None:
            material_purchase_totals[
                estimated_material_id
            ] = (
                material_purchase_totals.get(
                    estimated_material_id,
                    0.0,
                )
                + purchase_total
            )

        unplanned_material_id = material_used[
            "unplanned_material_id"
        ]

        if unplanned_material_id is not None:
            unplanned_material_purchase_totals[
                unplanned_material_id
            ] = (
                unplanned_material_purchase_totals.get(
                    unplanned_material_id,
                    0.0,
                )
                + purchase_total
            )

    estimated_material_cost = sum(
        float(material["unit_cost"] or 0)
        * float(material["quantity"] or 0)
        for material in materials
    )

    materials_used_summary = connection.execute(
        """
        SELECT
            COALESCE(
                SUM(
                    quantity
                    * unit_cost
                ),
                0
            ) AS total_cost

        FROM work_order_materials_used

        WHERE work_order_id = ?
          AND (
              estimated_material_id IS NOT NULL
              OR unplanned_material_id IS NOT NULL
          )
        """,
        (work_order_id,),
    ).fetchone()

    material_cost_variance = (
        estimated_material_cost
        - float(
            materials_used_summary[
                "total_cost"
            ]
            or 0
        )
    )

    photos = connection.execute(
        """
        SELECT
            work_order_photos.*,

            admin_users.first_name
                AS uploaded_by_first_name,

            admin_users.last_name
                AS uploaded_by_last_name

        FROM work_order_photos

        LEFT JOIN admin_users
            ON admin_users.id =
                work_order_photos.uploaded_by

        WHERE work_order_photos.work_order_id = ?

        ORDER BY
            work_order_photos.created_at DESC,
            work_order_photos.id DESC
        """,
        (work_order_id,),
    ).fetchall()

    time_entries = connection.execute(
        """
        SELECT
            work_order_time_entries.*,

            company_personnel.first_name
                AS worker_first_name,

            company_personnel.last_name
                AS worker_last_name,

            company_personnel.job_title
                AS worker_job_title,

            admin_users.first_name
                AS entered_by_first_name,

            admin_users.last_name
                AS entered_by_last_name

        FROM work_order_time_entries

        JOIN company_personnel
            ON company_personnel.id =
                work_order_time_entries.personnel_id

        LEFT JOIN admin_users
            ON admin_users.id =
                work_order_time_entries.entered_by

        WHERE work_order_time_entries.work_order_id = ?

        ORDER BY
            work_order_time_entries.work_date ASC,
            company_personnel.last_name
                COLLATE NOCASE,
            company_personnel.first_name
                COLLATE NOCASE,
            work_order_time_entries.id ASC
        """,
        (work_order_id,),
    ).fetchall()

    time_workers = connection.execute(
        """
        SELECT
            id,
            first_name,
            last_name,
            job_title
        FROM company_personnel
        WHERE is_active = 1
          AND is_time_worker = 1
        ORDER BY
            last_name COLLATE NOCASE,
            first_name COLLATE NOCASE,
            id
        """
    ).fetchall()

    time_summary = connection.execute(
        """
        SELECT
            COALESCE(
                SUM(lunch_hours),
                0
            ) AS lunch_hours,

            COALESCE(
                SUM(total_hours),
                0
            ) AS total_hours

        FROM work_order_time_entries

        WHERE work_order_id = ?
        """,
        (work_order_id,),
    ).fetchone()

    connection.close()

    if work_order is None:
        abort(404)

    return render_template(
        "admin_work_order_detail.html",
        work_order=work_order,
        formatted_work_order_number=(
            format_work_order_number(
                work_order[
                    "work_order_number"
                ]
            )
        ),
        materials=materials,
        unplanned_materials=unplanned_materials,
        subcontractors=subcontractors,
        subcontractor_summary=(
            subcontractor_summary
        ),
        materials_used=materials_used,
        material_purchase_totals=(
            material_purchase_totals
        ),
        unplanned_material_purchase_totals=(
            unplanned_material_purchase_totals
        ),
        materials_used_summary=(
            materials_used_summary
        ),
        estimated_material_cost=(
            estimated_material_cost
        ),
        material_cost_variance=(
            material_cost_variance
        ),
        photos=photos,
        time_entries=time_entries,
        time_workers=time_workers,
        time_summary=time_summary,
    )

@app.route(
    "/admin/work-orders/<int:work_order_id>/job-cost"
)
@admin_required
def admin_work_order_job_cost(
    work_order_id,
):
    connection = get_db_connection()

    work_order = connection.execute(
        """
        SELECT
            work_orders.*,

            customers.display_name
                AS customer_display_name,

            customers.commercial_name
                AS customer_commercial_name

        FROM work_orders

        JOIN customers
            ON customers.id =
                work_orders.customer_id

        WHERE work_orders.id = ?
        """,
        (work_order_id,),
    ).fetchone()

    if work_order is None:
        connection.close()
        abort(404)

    labor_summary = (
        get_work_order_labor_cost_summary(
            connection,
            work_order_id,
        )
    )

    materials_summary = connection.execute(
        """
        SELECT
            COALESCE(
                SUM(
                    quantity
                    * unit_cost
                ),
                0
            ) AS actual_cost

        FROM work_order_materials_used

        WHERE work_order_id = ?
        """,
        (work_order_id,),
    ).fetchone()

    subcontractor_summary = (
        connection.execute(
            """
            SELECT
                COALESCE(
                    SUM(actual_cost),
                    0
                ) AS actual_cost

            FROM work_order_subcontractors

            WHERE work_order_id = ?
            """,
            (work_order_id,),
        ).fetchone()
    )

    change_orders = connection.execute(
        """
        SELECT *
        FROM work_order_change_orders
        WHERE work_order_id = ?
        ORDER BY
            change_order_number ASC,
            id ASC
        """,
        (work_order_id,),
    ).fetchall()

    approved_change_order_summary = (
        connection.execute(
            """
            SELECT
                COALESCE(
                    SUM(amount),
                    0
                ) AS approved_total

            FROM work_order_change_orders

            WHERE work_order_id = ?
              AND status = 'approved'
            """,
            (work_order_id,),
        ).fetchone()
    )

    connection.close()

    actual_material_cost = float(
        materials_summary[
            "actual_cost"
        ]
        or 0
    )

    actual_subcontractor_cost = float(
        subcontractor_summary[
            "actual_cost"
        ]
        or 0
    )

    known_actual_cost = round(
        labor_summary[
            "total_labor_cost"
        ]
        + actual_material_cost
        + actual_subcontractor_cost,
        2,
    )

    approved_change_order_total = round(
        float(
            approved_change_order_summary[
                "approved_total"
            ]
            or 0
        ),
        2,
    )

    original_selling_price = (
        work_order[
            "original_selling_price"
        ]
    )

    current_selling_price = None
    project_profit = None
    actual_margin = None

    if original_selling_price is not None:
        original_selling_price = round(
            float(original_selling_price),
            2,
        )

        current_selling_price = round(
            original_selling_price
            + approved_change_order_total,
            2,
        )

        project_profit = round(
            current_selling_price
            - known_actual_cost,
            2,
        )

        if current_selling_price != 0:
            actual_margin = round(
                (
                    project_profit
                    / current_selling_price
                )
                * 100,
                2,
            )

    has_incomplete_labor_cost = bool(
        labor_summary[
            "has_salary_labor"
        ]
        or labor_summary[
            "has_uncosted_labor"
        ]
    )

    return render_template(
        "admin_work_order_job_cost.html",
        work_order=work_order,
        formatted_work_order_number=(
            format_work_order_number(
                work_order[
                    "work_order_number"
                ]
            )
        ),
        labor_summary=labor_summary,
        actual_material_cost=round(
            actual_material_cost,
            2,
        ),
        actual_subcontractor_cost=round(
            actual_subcontractor_cost,
            2,
        ),
        known_actual_cost=known_actual_cost,
        change_orders=change_orders,
        approved_change_order_total=(
            approved_change_order_total
        ),
        original_selling_price=(
            original_selling_price
        ),
        current_selling_price=(
            current_selling_price
        ),
        project_profit=project_profit,
        actual_margin=actual_margin,
        has_incomplete_labor_cost=(
            has_incomplete_labor_cost
        ),
    )

@app.route(
    "/admin/work-orders/<int:work_order_id>/job-cost/"
    "selling-price",
    methods=["POST"],
)
@admin_required
def admin_work_order_job_cost_selling_price(
    work_order_id,
):
    validate_csrf_token()

    connection = get_db_connection()

    work_order = connection.execute(
        """
        SELECT
            id,
            work_order_number
        FROM work_orders
        WHERE id = ?
        """,
        (work_order_id,),
    ).fetchone()

    if work_order is None:
        connection.close()
        abort(404)

    original_selling_price_text = (
        request.form.get(
            "original_selling_price",
            "",
        ).strip()
    )

    original_selling_price = None

    if original_selling_price_text:
        try:
            original_selling_price = float(
                original_selling_price_text
            )

            if original_selling_price < 0:
                raise ValueError

        except ValueError:
            connection.close()

            flash(
                (
                    "Original project selling price "
                    "must be zero or greater."
                ),
                "error",
            )

            return redirect(
                url_for(
                    "admin_work_order_job_cost",
                    work_order_id=work_order_id,
                )
            )

    connection.execute(
        """
        UPDATE work_orders
        SET
            original_selling_price = ?,
            updated_at = ?
        WHERE id = ?
        """,
        (
            original_selling_price,
            current_timestamp(),
            work_order_id,
        ),
    )

    connection.commit()
    connection.close()

    write_audit_log(
        action="work_order_selling_price_updated",
        category="work_orders",
        description=(
            f"{format_work_order_number(work_order['work_order_number'])} "
            "project selling price was updated."
        ),
        entity_type="work_order",
        entity_id=work_order_id,
    )

    flash(
        "Original project selling price was saved.",
        "success",
    )

    return redirect(
        url_for(
            "admin_work_order_job_cost",
            work_order_id=work_order_id,
        )
    )

@app.route(
    "/admin/work-orders/<int:work_order_id>/edit",
    methods=["GET", "POST"],
)
@admin_required
def admin_work_order_edit(
    work_order_id,
):
    connection = get_db_connection()

    work_order = connection.execute(
        """
        SELECT *
        FROM work_orders
        WHERE id = ?
        """,
        (work_order_id,),
    ).fetchone()

    if work_order is None:
        connection.close()
        abort(404)

    customer = connection.execute(
        """
        SELECT *
        FROM customers
        WHERE id = ?
        """,
        (work_order["customer_id"],),
    ).fetchone()

    contacts = connection.execute(
        """
        SELECT *
        FROM customer_contacts
        WHERE customer_id = ?
          AND is_active = 1
        ORDER BY
            is_primary DESC,
            last_name COLLATE NOCASE,
            first_name COLLATE NOCASE,
            id
        """,
        (work_order["customer_id"],),
    ).fetchall()

    materials = connection.execute(
        """
        SELECT *
        FROM work_order_materials
        WHERE work_order_id = ?
        ORDER BY
            display_order ASC,
            id ASC
        """,
        (work_order_id,),
    ).fetchall()

    if request.method == "POST":
        validate_csrf_token()

        contact_id = (
            request.form.get(
                "customer_contact_id",
                "",
            ).strip()
        )

        work_order_type = (
            request.form.get(
                "work_order_type",
                "",
            ).strip()
        )

        status = (
            request.form.get(
                "status",
                "open",
            )
            .strip()
            .lower()
        )

        scheduled_date = (
            request.form.get(
                "scheduled_date",
                "",
            ).strip()
        )

        project_address_line_1 = (
            request.form.get(
                "project_address_line_1",
                "",
            ).strip()
        )

        project_address_line_2 = (
            request.form.get(
                "project_address_line_2",
                "",
            ).strip()
        )

        project_city = (
            request.form.get(
                "project_city",
                "",
            ).strip()
        )

        project_state = (
            request.form.get(
                "project_state",
                "",
            )
            .strip()
            .upper()
        )

        project_postal_code = (
            request.form.get(
                "project_postal_code",
                "",
            ).strip()
        )

        work_description = (
            request.form.get(
                "work_description",
                "",
            ).strip()
        )

        scope_of_work = (
            request.form.get(
                "scope_of_work",
                "",
            ).strip()
        )

        total_onsite_hours_text = (
            request.form.get(
                "total_onsite_hours",
                "",
            ).strip()
        )

        total_travel_hours_text = (
            request.form.get(
                "total_travel_hours",
                "",
            ).strip()
        )

        subcontractor_used = (
            1
            if request.form.get(
                "subcontractor_used"
            )
            else 0
        )

        internal_notes = (
            request.form.get(
                "internal_notes",
                "",
            ).strip()
        )

        material_ids = request.form.getlist(
            "material_id[]"
        )

        material_names = request.form.getlist(
            "material_name[]"
        )

        material_quantities = request.form.getlist(
            "material_quantity[]"
        )

        material_units = request.form.getlist(
            "material_unit[]"
        )

        material_unit_costs = request.form.getlist(
            "material_unit_cost[]"
        )

        submitted_materials = []

        material_row_count = max(
            len(material_ids),
            len(material_names),
            len(material_quantities),
            len(material_units),
            len(material_unit_costs),
        )

        for material_index in range(
            material_row_count
        ):
            submitted_materials.append(
                {
                    "id": (
                        material_ids[
                            material_index
                        ].strip()
                        if material_index
                        < len(material_ids)
                        else ""
                    ),
                    "material_name": (
                        material_names[
                            material_index
                        ].strip()
                        if material_index
                        < len(material_names)
                        else ""
                    ),
                    "quantity": (
                        material_quantities[
                            material_index
                        ].strip()
                        if material_index
                        < len(material_quantities)
                        else ""
                    ),
                    "unit": (
                        material_units[
                            material_index
                        ].strip()
                        if material_index
                        < len(material_units)
                        else ""
                    ),
                    "unit_cost": (
                        material_unit_costs[
                            material_index
                        ].strip()
                        if material_index
                        < len(material_unit_costs)
                        else ""
                    ),
                }
            )

        errors = []

        total_onsite_hours = None
        total_travel_hours = None

        if total_onsite_hours_text:
            try:
                total_onsite_hours = float(
                    total_onsite_hours_text
                )

                if total_onsite_hours < 0:
                    raise ValueError

            except ValueError:
                errors.append(
                    (
                        "Total onsite hours must be "
                        "zero or greater."
                    )
                )

        if total_travel_hours_text:
            try:
                total_travel_hours = float(
                    total_travel_hours_text
                )

                if total_travel_hours < 0:
                    raise ValueError

            except ValueError:
                errors.append(
                    (
                        "Total travel hours must be "
                        "zero or greater."
                    )
                )

        cleaned_materials = []

        for material_index, material in enumerate(
            submitted_materials,
            start=1,
        ):
            material_name = material[
                "material_name"
            ]

            quantity_text = material[
                "quantity"
            ]

            unit = material[
                "unit"
            ]

            unit_cost_text = material[
                "unit_cost"
            ]

            row_has_data = any(
                [
                    material_name,
                    quantity_text,
                    unit,
                    unit_cost_text,
                ]
            )

            if not row_has_data:
                continue

            if not material_name:
                errors.append(
                    (
                        f"Material row {material_index} "
                        "needs a material name."
                    )
                )

                continue

            try:
                quantity = float(
                    quantity_text or 0
                )

                if quantity < 0:
                    raise ValueError

            except ValueError:
                errors.append(
                    (
                        f"Material row {material_index} "
                        "has an invalid quantity."
                    )
                )

                continue

            try:
                unit_cost = float(
                    unit_cost_text or 0
                )

                if unit_cost < 0:
                    raise ValueError

            except ValueError:
                errors.append(
                    (
                        f"Material row {material_index} "
                        "has an invalid unit cost."
                    )
                )

                continue

            cleaned_materials.append(
                {
                    "id": material["id"],
                    "material_name": material_name,
                    "quantity": quantity,
                    "unit": unit or None,
                    "unit_cost": unit_cost,
                }
            )

        valid_statuses = {
            "open",
            "scheduled",
            "in_progress",
            "completed",
            "cancelled",
        }

        if not work_order_type:
            errors.append(
                "Work order type is required."
            )

        if status not in valid_statuses:
            errors.append(
                "Select a valid work order status."
            )

        if (
            status == "scheduled"
            and not scheduled_date
        ):
            errors.append(
                (
                    "A scheduled work order must "
                    "have a scheduled date."
                )
            )

        if contact_id:
            selected_contact = (
                connection.execute(
                    """
                    SELECT id
                    FROM customer_contacts
                    WHERE id = ?
                      AND customer_id = ?
                      AND is_active = 1
                    """,
                    (
                        int(contact_id),
                        work_order["customer_id"],
                    ),
                ).fetchone()
            )

            if selected_contact is None:
                errors.append(
                    (
                        "Select a valid active "
                        "customer contact."
                    )
                )

        if not project_address_line_1:
            errors.append(
                "Project address is required."
            )

        if not project_city:
            errors.append(
                "Project city is required."
            )

        if not project_state:
            errors.append(
                "Project state is required."
            )

        if not project_postal_code:
            errors.append(
                (
                    "Project ZIP / Postal Code "
                    "is required."
                )
            )

        if errors:
            connection.close()

            for error in errors:
                flash(
                    error,
                    "error",
                )

            return render_template(
                "admin_work_order_edit.html",
                work_order=work_order,
                customer=customer,
                contacts=contacts,
                form_materials=(
                    submitted_materials
                ),
                formatted_work_order_number=(
                    format_work_order_number(
                        work_order[
                            "work_order_number"
                        ]
                    )
                ),
            )

        now = current_timestamp()

        connection.execute(
            """
            UPDATE work_orders
            SET
                customer_contact_id = ?,
                work_order_type = ?,
                status = ?,
                scheduled_date = ?,
                project_address_line_1 = ?,
                project_address_line_2 = ?,
                project_city = ?,
                project_state = ?,
                project_postal_code = ?,
                work_description = ?,
                scope_of_work = ?,
                total_onsite_hours = ?,
                total_travel_hours = ?,
                subcontractor_used = ?,
                internal_notes = ?,
                updated_at = ?
            WHERE id = ?
            """,
            (
                (
                    int(contact_id)
                    if contact_id
                    else None
                ),
                work_order_type,
                status,
                scheduled_date or None,
                project_address_line_1,
                project_address_line_2 or None,
                project_city,
                project_state,
                project_postal_code,
                work_description or None,
                scope_of_work or None,
                total_onsite_hours,
                total_travel_hours,
                subcontractor_used,
                internal_notes or None,
                now,
                work_order_id,
            ),
        )

        existing_material_ids = {
            material["id"]
            for material in materials
        }

        retained_material_ids = set()

        for display_order, material in enumerate(
            cleaned_materials
        ):
            material_id_text = material["id"]

            if material_id_text:
                try:
                    material_id = int(
                        material_id_text
                    )
                except ValueError:
                    material_id = None

                if (
                    material_id is not None
                    and material_id
                    in existing_material_ids
                ):
                    connection.execute(
                        """
                        UPDATE work_order_materials
                        SET
                            material_name = ?,
                            quantity = ?,
                            unit = ?,
                            unit_cost = ?,
                            display_order = ?,
                            updated_at = ?
                        WHERE id = ?
                          AND work_order_id = ?
                        """,
                        (
                            material["material_name"],
                            material["quantity"],
                            material["unit"],
                            material["unit_cost"],
                            display_order,
                            now,
                            material_id,
                            work_order_id,
                        ),
                    )

                    retained_material_ids.add(
                        material_id
                    )

                    continue

            cursor = connection.execute(
                """
                INSERT INTO work_order_materials (
                    work_order_id,
                    material_name,
                    quantity,
                    unit,
                    unit_cost,
                    display_order,
                    created_at,
                    updated_at
                )
                VALUES (
                    ?, ?, ?, ?, ?, ?, ?, ?
                )
                """,
                (
                    work_order_id,
                    material["material_name"],
                    material["quantity"],
                    material["unit"],
                    material["unit_cost"],
                    display_order,
                    now,
                    now,
                ),
            )

            retained_material_ids.add(
                cursor.lastrowid
            )

        removed_material_ids = (
            existing_material_ids
            - retained_material_ids
        )

        for removed_material_id in removed_material_ids:
            connection.execute(
                """
                UPDATE work_order_materials_used
                SET estimated_material_id = NULL
                WHERE work_order_id = ?
                  AND estimated_material_id = ?
                """,
                (
                    work_order_id,
                    removed_material_id,
                ),
            )

            connection.execute(
                """
                DELETE FROM work_order_materials
                WHERE id = ?
                  AND work_order_id = ?
                """,
                (
                    removed_material_id,
                    work_order_id,
                ),
            )

        connection.commit()
        connection.close()

        formatted_number = (
            format_work_order_number(
                work_order[
                    "work_order_number"
                ]
            )
        )

        write_audit_log(
            action="work_order_updated",
            category="work_orders",
            description=(
                f"{formatted_number} "
                "was updated."
            ),
            entity_type="work_order",
            entity_id=work_order_id,
        )

        flash(
            (
                f"{formatted_number} "
                "was updated successfully."
            ),
            "success",
        )

        return redirect(
            url_for(
                "admin_work_order_detail",
                work_order_id=work_order_id,
            )
        )

    connection.close()

    form_materials = [
        {
            "id": material["id"],
            "material_name": (
                material["material_name"]
            ),
            "quantity": material["quantity"],
            "unit": material["unit"] or "",
            "unit_cost": material["unit_cost"],
        }
        for material in materials
    ]

    if not form_materials:
        form_materials = [
            {
                "id": "",
                "material_name": "",
                "quantity": "",
                "unit": "",
                "unit_cost": "",
            }
        ]

    return render_template(
        "admin_work_order_edit.html",
        work_order=work_order,
        customer=customer,
        contacts=contacts,
        form_materials=form_materials,
        formatted_work_order_number=(
            format_work_order_number(
                work_order[
                    "work_order_number"
                ]
            )
        ),
    )

@app.route(
    "/admin/work-orders/<int:work_order_id>/subcontractors/add",
    methods=["POST"],
)
@admin_required
def admin_work_order_subcontractor_add(
    work_order_id,
):
    validate_csrf_token()

    connection = get_db_connection()

    work_order = connection.execute(
        """
        SELECT
            id,
            work_order_number,
            subcontractor_used
        FROM work_orders
        WHERE id = ?
        """,
        (work_order_id,),
    ).fetchone()

    if work_order is None:
        connection.close()
        abort(404)

    if not work_order["subcontractor_used"]:
        connection.close()

        flash(
            (
                "Subcontractor labor is not enabled "
                "for this work order."
            ),
            "error",
        )

        return redirect(
            url_for(
                "admin_work_order_detail",
                work_order_id=work_order_id,
            )
        )

    subcontractor_name = (
        request.form.get(
            "subcontractor_name",
            "",
        ).strip()
    )

    scope_description = (
        request.form.get(
            "scope_description",
            "",
        ).strip()
    )

    pricing_basis = (
        request.form.get(
            "pricing_basis",
            "",
        ).strip()
    )

    estimated_cost_text = (
        request.form.get(
            "estimated_cost",
            "",
        ).strip()
    )

    actual_cost_text = (
        request.form.get(
            "actual_cost",
            "",
        ).strip()
    )

    notes = (
        request.form.get(
            "notes",
            "",
        ).strip()
    )

    valid_pricing_bases = {
        "Per SQ",
        "Per SF",
        "Per LF",
        "Per Unit",
        "Lump Sum",
        "Other",
    }

    errors = []

    if not subcontractor_name:
        errors.append(
            "Subcontractor is required."
        )

    if (
        pricing_basis
        and pricing_basis
        not in valid_pricing_bases
    ):
        errors.append(
            "Choose a valid pricing basis."
        )

    estimated_cost = None

    if estimated_cost_text:
        try:
            estimated_cost = float(
                estimated_cost_text
            )

            if estimated_cost < 0:
                raise ValueError

        except ValueError:
            errors.append(
                (
                    "Estimated cost must be a "
                    "number that is zero or greater."
                )
            )

    actual_cost = None

    if actual_cost_text:
        try:
            actual_cost = float(
                actual_cost_text
            )

            if actual_cost < 0:
                raise ValueError

        except ValueError:
            errors.append(
                (
                    "Actual cost must be a "
                    "number that is zero or greater."
                )
            )

    if errors:
        connection.close()

        for error in errors:
            flash(
                error,
                "error",
            )

        return redirect(
            url_for(
                "admin_work_order_detail",
                work_order_id=work_order_id,
            )
            + "#work-order-subcontractors"
        )

    next_display_order = connection.execute(
        """
        SELECT
            COALESCE(
                MAX(display_order),
                -1
            ) + 1
        FROM work_order_subcontractors
        WHERE work_order_id = ?
        """,
        (work_order_id,),
    ).fetchone()[0]

    now = current_timestamp()

    connection.execute(
        """
        INSERT INTO work_order_subcontractors (
            work_order_id,
            subcontractor_name,
            scope_description,
            pricing_basis,
            estimated_cost,
            actual_cost,
            notes,
            display_order,
            created_at,
            updated_at
        )
        VALUES (
            ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
        )
        """,
        (
            work_order_id,
            subcontractor_name,
            scope_description or None,
            pricing_basis or None,
            estimated_cost,
            actual_cost,
            notes or None,
            next_display_order,
            now,
            now,
        ),
    )

    connection.commit()
    connection.close()

    formatted_number = (
        format_work_order_number(
            work_order[
                "work_order_number"
            ]
        )
    )

    write_audit_log(
        action="work_order_subcontractor_added",
        category="work_orders",
        description=(
            f"Subcontractor labor was added to "
            f"{formatted_number}."
        ),
        entity_type="work_order",
        entity_id=work_order_id,
    )

    flash(
        "Subcontractor labor was added.",
        "success",
    )

    return redirect(
        url_for(
            "admin_work_order_detail",
            work_order_id=work_order_id,
        )
        + "#work-order-subcontractors"
    )


@app.route(
    "/admin/work-orders/<int:work_order_id>/subcontractors/"
    "<int:subcontractor_id>/edit",
    methods=["POST"],
)
@admin_required
def admin_work_order_subcontractor_edit(
    work_order_id,
    subcontractor_id,
):
    validate_csrf_token()

    connection = get_db_connection()

    subcontractor = connection.execute(
        """
        SELECT
            work_order_subcontractors.*,
            work_orders.work_order_number
        FROM work_order_subcontractors
        JOIN work_orders
            ON work_orders.id =
                work_order_subcontractors.work_order_id
        WHERE work_order_subcontractors.id = ?
          AND work_order_subcontractors.work_order_id = ?
        """,
        (
            subcontractor_id,
            work_order_id,
        ),
    ).fetchone()

    if subcontractor is None:
        connection.close()
        abort(404)

    subcontractor_name = (
        request.form.get(
            "subcontractor_name",
            "",
        ).strip()
    )

    scope_description = (
        request.form.get(
            "scope_description",
            "",
        ).strip()
    )

    pricing_basis = (
        request.form.get(
            "pricing_basis",
            "",
        ).strip()
    )

    estimated_cost_text = (
        request.form.get(
            "estimated_cost",
            "",
        ).strip()
    )

    actual_cost_text = (
        request.form.get(
            "actual_cost",
            "",
        ).strip()
    )

    notes = (
        request.form.get(
            "notes",
            "",
        ).strip()
    )

    valid_pricing_bases = {
        "Per SQ",
        "Per SF",
        "Per LF",
        "Per Unit",
        "Lump Sum",
        "Other",
    }

    errors = []

    if not subcontractor_name:
        errors.append(
            "Subcontractor is required."
        )

    if (
        pricing_basis
        and pricing_basis
        not in valid_pricing_bases
    ):
        errors.append(
            "Choose a valid pricing basis."
        )

    estimated_cost = None

    if estimated_cost_text:
        try:
            estimated_cost = float(
                estimated_cost_text
            )

            if estimated_cost < 0:
                raise ValueError

        except ValueError:
            errors.append(
                (
                    "Estimated cost must be a "
                    "number that is zero or greater."
                )
            )

    actual_cost = None

    if actual_cost_text:
        try:
            actual_cost = float(
                actual_cost_text
            )

            if actual_cost < 0:
                raise ValueError

        except ValueError:
            errors.append(
                (
                    "Actual cost must be a "
                    "number that is zero or greater."
                )
            )

    if errors:
        connection.close()

        for error in errors:
            flash(
                error,
                "error",
            )

        return redirect(
            url_for(
                "admin_work_order_detail",
                work_order_id=work_order_id,
            )
            + "#work-order-subcontractors"
        )

    now = current_timestamp()

    connection.execute(
        """
        UPDATE work_order_subcontractors
        SET
            subcontractor_name = ?,
            scope_description = ?,
            pricing_basis = ?,
            estimated_cost = ?,
            actual_cost = ?,
            notes = ?,
            updated_at = ?
        WHERE id = ?
          AND work_order_id = ?
        """,
        (
            subcontractor_name,
            scope_description or None,
            pricing_basis or None,
            estimated_cost,
            actual_cost,
            notes or None,
            now,
            subcontractor_id,
            work_order_id,
        ),
    )

    connection.commit()
    connection.close()

    formatted_number = (
        format_work_order_number(
            subcontractor[
                "work_order_number"
            ]
        )
    )

    write_audit_log(
        action="work_order_subcontractor_updated",
        category="work_orders",
        description=(
            f"Subcontractor labor was updated on "
            f"{formatted_number}."
        ),
        entity_type="work_order",
        entity_id=work_order_id,
    )

    flash(
        "Subcontractor labor was updated.",
        "success",
    )

    return redirect(
        url_for(
            "admin_work_order_detail",
            work_order_id=work_order_id,
        )
        + "#work-order-subcontractors"
    )


@app.route(
    "/admin/work-orders/<int:work_order_id>/subcontractors/"
    "<int:subcontractor_id>/delete",
    methods=["POST"],
)
@admin_required
def admin_work_order_subcontractor_delete(
    work_order_id,
    subcontractor_id,
):
    validate_csrf_token()

    connection = get_db_connection()

    subcontractor = connection.execute(
        """
        SELECT
            work_order_subcontractors.*,
            work_orders.work_order_number
        FROM work_order_subcontractors
        JOIN work_orders
            ON work_orders.id =
                work_order_subcontractors.work_order_id
        WHERE work_order_subcontractors.id = ?
          AND work_order_subcontractors.work_order_id = ?
        """,
        (
            subcontractor_id,
            work_order_id,
        ),
    ).fetchone()

    if subcontractor is None:
        connection.close()
        abort(404)

    connection.execute(
        """
        DELETE FROM work_order_subcontractors
        WHERE id = ?
          AND work_order_id = ?
        """,
        (
            subcontractor_id,
            work_order_id,
        ),
    )

    connection.commit()
    connection.close()

    formatted_number = (
        format_work_order_number(
            subcontractor[
                "work_order_number"
            ]
        )
    )

    write_audit_log(
        action="work_order_subcontractor_deleted",
        category="work_orders",
        description=(
            f"Subcontractor labor was deleted from "
            f"{formatted_number}."
        ),
        entity_type="work_order",
        entity_id=work_order_id,
    )

    flash(
        "Subcontractor labor was deleted.",
        "success",
    )

    return redirect(
        url_for(
            "admin_work_order_detail",
            work_order_id=work_order_id,
        )
        + "#work-order-subcontractors"
    )

@app.route(
    "/admin/work-orders/<int:work_order_id>/"
    "unplanned-materials/add",
    methods=["POST"],
)
@admin_required
def admin_work_order_unplanned_material_add(
    work_order_id,
):
    validate_csrf_token()

    connection = get_db_connection()

    work_order = connection.execute(
        """
        SELECT
            id,
            work_order_number
        FROM work_orders
        WHERE id = ?
        """,
        (work_order_id,),
    ).fetchone()

    if work_order is None:
        connection.close()
        abort(404)

    invoice_number = (
        request.form.get(
            "invoice_number",
            "",
        ).strip()
    )

    material_name = (
        request.form.get(
            "material_name",
            "",
        ).strip()
    )

    unit = (
        request.form.get(
            "unit",
            "",
        ).strip()
    )

    quantity_text = (
        request.form.get(
            "quantity",
            "",
        ).strip()
    )

    unit_cost_text = (
        request.form.get(
            "unit_cost",
            "",
        ).strip()
    )

    errors = []

    if not material_name:
        errors.append(
            "Material name is required."
        )

    try:
        quantity = float(
            quantity_text
        )

        if quantity < 0:
            raise ValueError

    except ValueError:
        quantity = 0

        errors.append(
            (
                "Quantity must be a number "
                "that is zero or greater."
            )
        )

    try:
        unit_cost = float(
            unit_cost_text
        )

        if unit_cost < 0:
            raise ValueError

    except ValueError:
        unit_cost = 0

        errors.append(
            (
                "Unit cost must be a number "
                "that is zero or greater."
            )
        )

    if errors:
        connection.close()

        for error in errors:
            flash(
                error,
                "error",
            )

        return redirect(
            url_for(
                "admin_work_order_detail",
                work_order_id=work_order_id,
            )
            + "#work-order-materials"
        )

    next_parent_display_order = connection.execute(
        """
        SELECT
            COALESCE(
                MAX(display_order),
                -1
            ) + 1
        FROM work_order_unplanned_materials
        WHERE work_order_id = ?
        """,
        (work_order_id,),
    ).fetchone()[0]

    next_purchase_display_order = connection.execute(
        """
        SELECT
            COALESCE(
                MAX(display_order),
                -1
            ) + 1
        FROM work_order_materials_used
        WHERE work_order_id = ?
        """,
        (work_order_id,),
    ).fetchone()[0]

    now = current_timestamp()

    cursor = connection.execute(
        """
        INSERT INTO work_order_unplanned_materials (
            work_order_id,
            material_name,
            unit,
            display_order,
            created_at,
            updated_at
        )
        VALUES (
            ?, ?, ?, ?, ?, ?
        )
        """,
        (
            work_order_id,
            material_name,
            unit or None,
            next_parent_display_order,
            now,
            now,
        ),
    )

    unplanned_material_id = cursor.lastrowid

    connection.execute(
        """
        INSERT INTO work_order_materials_used (
            work_order_id,
            estimated_material_id,
            unplanned_material_id,
            invoice_number,
            material_name,
            quantity,
            unit,
            unit_cost,
            display_order,
            created_at,
            updated_at
        )
        VALUES (
            ?, NULL, ?, ?, ?, ?, ?, ?, ?, ?, ?
        )
        """,
        (
            work_order_id,
            unplanned_material_id,
            invoice_number or None,
            material_name,
            quantity,
            unit or None,
            unit_cost,
            next_purchase_display_order,
            now,
            now,
        ),
    )

    connection.commit()
    connection.close()

    formatted_number = (
        format_work_order_number(
            work_order[
                "work_order_number"
            ]
        )
    )

    write_audit_log(
        action="work_order_unplanned_material_added",
        category="work_orders",
        description=(
            f"Additional material was added to "
            f"{formatted_number}."
        ),
        entity_type="work_order",
        entity_id=work_order_id,
    )

    flash(
        "Material was added.",
        "success",
    )

    return redirect(
        url_for(
            "admin_work_order_detail",
            work_order_id=work_order_id,
        )
        + "#work-order-materials"
    )

@app.route(
    "/admin/work-orders/<int:work_order_id>/materials-used/add",
    methods=["POST"],
)
@admin_required
def admin_work_order_material_used_add(
    work_order_id,
):
    validate_csrf_token()

    connection = get_db_connection()

    work_order = connection.execute(
        """
        SELECT
            id,
            work_order_number
        FROM work_orders
        WHERE id = ?
        """,
        (work_order_id,),
    ).fetchone()

    if work_order is None:
        connection.close()
        abort(404)

    estimated_material_id_text = (
        request.form.get(
            "estimated_material_id",
            "",
        ).strip()
    )

    invoice_number = (
        request.form.get(
            "invoice_number",
            "",
        ).strip()
    )

    quantity_text = (
        request.form.get(
            "quantity",
            "",
        ).strip()
    )

    unit_cost_text = (
        request.form.get(
            "unit_cost",
            "",
        ).strip()
    )

    errors = []
    estimated_material = None

    try:
        estimated_material_id = int(
            estimated_material_id_text
        )
    except (TypeError, ValueError):
        estimated_material_id = None

    if estimated_material_id is not None:
        estimated_material = connection.execute(
            """
            SELECT
                id,
                material_name,
                unit
            FROM work_order_materials
            WHERE id = ?
              AND work_order_id = ?
            """,
            (
                estimated_material_id,
                work_order_id,
            ),
        ).fetchone()

    if estimated_material is None:
        errors.append(
            (
                "Select a valid estimated material "
                "for this invoice."
            )
        )

    try:
        quantity = float(
            quantity_text
        )

        if quantity < 0:
            raise ValueError

    except ValueError:
        quantity = 0

        errors.append(
            (
                "Quantity must be a number "
                "that is zero or greater."
            )
        )

    try:
        unit_cost = float(
            unit_cost_text
        )

        if unit_cost < 0:
            raise ValueError

    except ValueError:
        unit_cost = 0

        errors.append(
            (
                "Unit cost must be a number "
                "that is zero or greater."
            )
        )

    if errors:
        connection.close()

        for error in errors:
            flash(
                error,
                "error",
            )

        return redirect(
            url_for(
                "admin_work_order_detail",
                work_order_id=work_order_id,
            )
            + "#work-order-materials"
        )

    next_display_order = connection.execute(
        """
        SELECT
            COALESCE(
                MAX(display_order),
                -1
            ) + 1
        FROM work_order_materials_used
        WHERE work_order_id = ?
        """,
        (work_order_id,),
    ).fetchone()[0]

    now = current_timestamp()

    connection.execute(
        """
        INSERT INTO work_order_materials_used (
            work_order_id,
            estimated_material_id,
            invoice_number,
            material_name,
            quantity,
            unit,
            unit_cost,
            display_order,
            created_at,
            updated_at
        )
        VALUES (
            ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
        )
        """,
        (
            work_order_id,
            estimated_material_id,
            invoice_number or None,
            estimated_material["material_name"],
            quantity,
            estimated_material["unit"],
            unit_cost,
            next_display_order,
            now,
            now,
        ),
    )

    connection.commit()
    connection.close()

    formatted_number = (
        format_work_order_number(
            work_order[
                "work_order_number"
            ]
        )
    )

    write_audit_log(
        action="work_order_material_used_added",
        category="work_orders",
        description=(
            f"Material invoice was added to "
            f"{formatted_number}."
        ),
        entity_type="work_order",
        entity_id=work_order_id,
    )

    flash(
        "Material invoice was added.",
        "success",
    )

    return redirect(
        url_for(
            "admin_work_order_detail",
            work_order_id=work_order_id,
        )
        + "#work-order-materials"
    )

@app.route(
    "/admin/work-orders/<int:work_order_id>/materials-used/"
    "<int:material_used_id>/delete",
    methods=["POST"],
)
@admin_required
def admin_work_order_material_used_delete(
    work_order_id,
    material_used_id,
):
    validate_csrf_token()

    connection = get_db_connection()

    material_used = connection.execute(
        """
        SELECT
            work_order_materials_used.*,
            work_orders.work_order_number
        FROM work_order_materials_used

        JOIN work_orders
            ON work_orders.id =
                work_order_materials_used.work_order_id

        WHERE work_order_materials_used.id = ?
          AND work_order_materials_used.work_order_id = ?
        """,
        (
            material_used_id,
            work_order_id,
        ),
    ).fetchone()

    if material_used is None:
        connection.close()
        abort(404)

    connection.execute(
        """
        DELETE FROM work_order_materials_used
        WHERE id = ?
          AND work_order_id = ?
        """,
        (
            material_used_id,
            work_order_id,
        ),
    )

    remaining_materials = connection.execute(
        """
        SELECT id
        FROM work_order_materials_used
        WHERE work_order_id = ?
        ORDER BY
            display_order ASC,
            id ASC
        """,
        (work_order_id,),
    ).fetchall()

    for display_order, material in enumerate(
        remaining_materials
    ):
        connection.execute(
            """
            UPDATE work_order_materials_used
            SET display_order = ?
            WHERE id = ?
            """,
            (
                display_order,
                material["id"],
            ),
        )

    connection.commit()
    connection.close()

    formatted_number = (
        format_work_order_number(
            material_used[
                "work_order_number"
            ]
        )
    )

    write_audit_log(
        action="work_order_material_used_deleted",
        category="work_orders",
        description=(
            f"Material used was deleted from "
            f"{formatted_number}."
        ),
        entity_type="work_order",
        entity_id=work_order_id,
    )

    flash(
        "Material used was deleted.",
        "success",
    )

    return redirect(
        url_for(
            "admin_work_order_detail",
            work_order_id=work_order_id,
        )
        + "#work-order-materials"
    )

@app.route(
    "/admin/work-orders/<int:work_order_id>/"
    "unplanned-materials/"
    "<int:unplanned_material_id>/delete",
    methods=["POST"],
)
@admin_required
def admin_work_order_unplanned_material_delete(
    work_order_id,
    unplanned_material_id,
):
    validate_csrf_token()

    connection = get_db_connection()

    material = connection.execute(
        """
        SELECT
            work_order_unplanned_materials.*,
            work_orders.work_order_number
        FROM work_order_unplanned_materials

        JOIN work_orders
            ON work_orders.id =
                work_order_unplanned_materials.work_order_id

        WHERE work_order_unplanned_materials.id = ?
          AND work_order_unplanned_materials.work_order_id = ?
        """,
        (
            unplanned_material_id,
            work_order_id,
        ),
    ).fetchone()

    if material is None:
        connection.close()
        abort(404)

    connection.execute(
        """
        DELETE FROM work_order_materials_used
        WHERE work_order_id = ?
          AND unplanned_material_id = ?
        """,
        (
            work_order_id,
            unplanned_material_id,
        ),
    )

    connection.execute(
        """
        DELETE FROM work_order_unplanned_materials
        WHERE id = ?
          AND work_order_id = ?
        """,
        (
            unplanned_material_id,
            work_order_id,
        ),
    )

    connection.commit()
    connection.close()

    formatted_number = (
        format_work_order_number(
            material[
                "work_order_number"
            ]
        )
    )

    write_audit_log(
        action="work_order_unplanned_material_deleted",
        category="work_orders",
        description=(
            f"Additional material was deleted from "
            f"{formatted_number}."
        ),
        entity_type="work_order",
        entity_id=work_order_id,
    )

    flash(
        "Material was deleted.",
        "success",
    )

    return redirect(
        url_for(
            "admin_work_order_detail",
            work_order_id=work_order_id,
        )
        + "#work-order-materials"
    )

@app.route(
    "/admin/work-orders/<int:work_order_id>/photos/upload",
    methods=["POST"],
)
@admin_required
def admin_work_order_photos_upload(
    work_order_id,
):
    validate_csrf_token()

    connection = get_db_connection()

    work_order = connection.execute(
        """
        SELECT
            id,
            work_order_number
        FROM work_orders
        WHERE id = ?
        """,
        (work_order_id,),
    ).fetchone()

    if work_order is None:
        connection.close()
        abort(404)

    uploaded_files = [
        uploaded_file
        for uploaded_file
        in request.files.getlist(
            "work_order_photos"
        )
        if (
            uploaded_file
            and uploaded_file.filename
        )
    ]

    if not uploaded_files:
        connection.close()

        flash(
            "Choose at least one photo to upload.",
            "error",
        )

        return redirect(
            url_for(
                "admin_work_order_detail",
                work_order_id=work_order_id,
            )
            + "#work-order-photos"
        )

    if (
        len(uploaded_files)
        > WORK_ORDER_PHOTO_MAX_FILES_PER_UPLOAD
    ):
        connection.close()

        flash(
            (
                "Upload no more than "
                f"{WORK_ORDER_PHOTO_MAX_FILES_PER_UPLOAD} "
                "photos at one time."
            ),
            "error",
        )

        return redirect(
            url_for(
                "admin_work_order_detail",
                work_order_id=work_order_id,
            )
            + "#work-order-photos"
        )

    current_admin = (
        get_current_admin_user()
    )

    now = current_timestamp()

    saved_files = []

    try:
        for uploaded_file in uploaded_files:
            photo_data = (
                save_work_order_photo(
                    uploaded_file,
                    work_order_id,
                )
            )

            saved_files.append(
                photo_data
            )

            connection.execute(
                """
                INSERT INTO work_order_photos (
                    work_order_id,
                    filename,
                    thumbnail_filename,
                    original_filename,
                    uploaded_by,
                    created_at
                )
                VALUES (
                    ?, ?, ?, ?, ?, ?
                )
                """,
                (
                    work_order_id,
                    photo_data[
                        "filename"
                    ],
                    photo_data[
                        "thumbnail_filename"
                    ],
                    photo_data[
                        "original_filename"
                    ],
                    (
                        current_admin["id"]
                        if current_admin
                        else None
                    ),
                    now,
                ),
            )

        connection.commit()

    except (
        ValueError,
        OSError,
    ) as exc:
        connection.rollback()
        connection.close()

        upload_directory = (
            get_work_order_photo_directory(
                work_order_id
            )
        )

        for saved_file in saved_files:
            for filename in (
                saved_file["filename"],
                saved_file[
                    "thumbnail_filename"
                ],
            ):
                file_path = os.path.join(
                    upload_directory,
                    filename,
                )

                if os.path.exists(
                    file_path
                ):
                    os.remove(
                        file_path
                    )

        flash(
            str(exc),
            "error",
        )

        return redirect(
            url_for(
                "admin_work_order_detail",
                work_order_id=work_order_id,
            )
            + "#work-order-photos"
        )

    connection.close()

    formatted_number = (
        format_work_order_number(
            work_order[
                "work_order_number"
            ]
        )
    )

    write_audit_log(
        action="work_order_photos_uploaded",
        category="work_orders",
        description=(
            f"{len(saved_files)} photo(s) "
            f"were added to {formatted_number}."
        ),
        entity_type="work_order",
        entity_id=work_order_id,
    )

    flash(
        (
            f"{len(saved_files)} photo(s) "
            "uploaded successfully."
        ),
        "success",
    )

    return redirect(
        url_for(
            "admin_work_order_detail",
            work_order_id=work_order_id,
        )
        + "#work-order-photos"
    )


@app.route(
    "/admin/work-orders/<int:work_order_id>/photos/"
    "<int:photo_id>/<photo_size>"
)
@admin_required
def admin_work_order_photo_file(
    work_order_id,
    photo_id,
    photo_size,
):
    connection = get_db_connection()

    photo = connection.execute(
        """
        SELECT *
        FROM work_order_photos
        WHERE id = ?
          AND work_order_id = ?
        """,
        (
            photo_id,
            work_order_id,
        ),
    ).fetchone()

    connection.close()

    if photo is None:
        abort(404)

    if photo_size == "thumbnail":
        filename = photo[
            "thumbnail_filename"
        ]

    elif photo_size == "full":
        filename = photo[
            "filename"
        ]

    else:
        abort(404)

    return send_from_directory(
        get_work_order_photo_directory(
            work_order_id
        ),
        filename,
    )


@app.route(
    "/admin/work-orders/<int:work_order_id>/photos/"
    "<int:photo_id>/delete",
    methods=["POST"],
)
@admin_required
def admin_work_order_photo_delete(
    work_order_id,
    photo_id,
):
    validate_csrf_token()

    connection = get_db_connection()

    photo = connection.execute(
        """
        SELECT
            work_order_photos.*,
            work_orders.work_order_number

        FROM work_order_photos

        JOIN work_orders
            ON work_orders.id =
                work_order_photos.work_order_id

        WHERE work_order_photos.id = ?
          AND work_order_photos.work_order_id = ?
        """,
        (
            photo_id,
            work_order_id,
        ),
    ).fetchone()

    if photo is None:
        connection.close()
        abort(404)

    connection.execute(
        """
        DELETE FROM work_order_photos
        WHERE id = ?
          AND work_order_id = ?
        """,
        (
            photo_id,
            work_order_id,
        ),
    )

    connection.commit()
    connection.close()

    upload_directory = (
        get_work_order_photo_directory(
            work_order_id
        )
    )

    for filename in (
        photo["filename"],
        photo["thumbnail_filename"],
    ):
        file_path = os.path.join(
            upload_directory,
            filename,
        )

        if os.path.exists(
            file_path
        ):
            os.remove(
                file_path
            )

    formatted_number = (
        format_work_order_number(
            photo[
                "work_order_number"
            ]
        )
    )

    write_audit_log(
        action="work_order_photo_deleted",
        category="work_orders",
        description=(
            "A photo was deleted from "
            f"{formatted_number}."
        ),
        entity_type="work_order",
        entity_id=work_order_id,
    )

    flash(
        "Work order photo deleted.",
        "success",
    )

    return redirect(
        url_for(
            "admin_work_order_detail",
            work_order_id=work_order_id,
        )
        + "#work-order-photos"
    )

@app.route(
    "/admin/work-orders/<int:work_order_id>/time-entries/add",
    methods=["POST"],
)
@admin_required
def admin_work_order_time_entry_add(
    work_order_id,
):
    validate_csrf_token()

    connection = get_db_connection()

    work_order = connection.execute(
        """
        SELECT
            id,
            work_order_number
        FROM work_orders
        WHERE id = ?
        """,
        (work_order_id,),
    ).fetchone()

    if work_order is None:
        connection.close()
        abort(404)

    work_date = (
        request.form.get(
            "work_date",
            "",
        ).strip()
    )

    personnel_id_text = (
        request.form.get(
            "personnel_id",
            "",
        ).strip()
    )

    time_in = (
        request.form.get(
            "time_in",
            "",
        ).strip()
    )

    time_out = (
        request.form.get(
            "time_out",
            "",
        ).strip()
    )

    lunch_applies = bool(
        request.form.get(
            "lunch_applies"
        )
    )

    is_double_time = bool(
        request.form.get(
            "is_double_time"
        )
    )

    notes = (
        request.form.get(
            "notes",
            "",
        ).strip()
    )

    errors = []

    try:
        datetime.strptime(
            work_date,
            "%Y-%m-%d",
        )

    except ValueError:
        errors.append(
            "Enter a valid work date."
        )

    personnel = None

    if personnel_id_text:
        try:
            personnel_id = int(
                personnel_id_text
            )

        except ValueError:
            personnel_id = None

        if personnel_id is not None:
            personnel = connection.execute(
                """
                SELECT *
                FROM company_personnel
                WHERE id = ?
                  AND is_active = 1
                  AND is_time_worker = 1
                """,
                (personnel_id,),
            ).fetchone()

    if personnel is None:
        errors.append(
            (
                "Select an active person who "
                "is enabled for time tracking."
            )
        )

    parsed_time_in = None
    parsed_time_out = None

    try:
        parsed_time_in = datetime.strptime(
            time_in,
            "%H:%M",
        )

    except ValueError:
        errors.append(
            "Enter a valid Time In."
        )

    try:
        parsed_time_out = datetime.strptime(
            time_out,
            "%H:%M",
        )

    except ValueError:
        errors.append(
            "Enter a valid Time Out."
        )

    if (
        parsed_time_in is not None
        and parsed_time_out is not None
        and parsed_time_out <= parsed_time_in
    ):
        errors.append(
            (
                "Time Out must be later than "
                "Time In."
            )
        )

    if (
        lunch_applies
        and personnel is not None
        and work_date
    ):
        existing_lunch = connection.execute(
            """
            SELECT
                work_order_time_entries.id,
                work_orders.work_order_number
            FROM work_order_time_entries

            JOIN work_orders
                ON work_orders.id =
                    work_order_time_entries.work_order_id

            WHERE work_order_time_entries.personnel_id = ?
              AND work_order_time_entries.work_date = ?
              AND work_order_time_entries.lunch_hours > 0
            LIMIT 1
            """,
            (
                personnel["id"],
                work_date,
            ),
        ).fetchone()

        if existing_lunch is not None:
            errors.append(
                (
                    "This worker already has a "
                    "lunch deduction for this date "
                    "on "
                    + format_work_order_number(
                        existing_lunch[
                            "work_order_number"
                        ]
                    )
                    + "."
                )
            )

    if errors:
        connection.close()

        for error in errors:
            flash(
                error,
                "error",
            )

        return redirect(
            url_for(
                "admin_work_order_detail",
                work_order_id=work_order_id,
            )
            + "#work-order-timesheet"
        )

    calculated_time = (
        calculate_work_order_time(
            time_in,
            time_out,
            lunch_applies,
        )
    )

    current_admin = (
        get_current_admin_user()
    )

    now = current_timestamp()

    labor_snapshot = (
        get_personnel_labor_snapshot(
            personnel
        )
    )

    cursor = connection.execute(
        """
        INSERT INTO work_order_time_entries (
            work_order_id,
            personnel_id,
            work_date,
            time_in,
            time_out,
            onsite_hours,
            travel_hours,
            lunch_hours,
            total_hours,
            is_double_time,
            pay_type_snapshot,
            hourly_rate_snapshot,
            overtime_multiplier_snapshot,
            double_time_multiplier_snapshot,
            notes,
            entered_by,
            created_at,
            updated_at
        )
        VALUES (
            ?, ?, ?, ?, ?,
            0, 0, ?, ?, ?,
            ?, ?, ?, ?,
            ?, ?, ?, ?
        )
        """,
        (
            work_order_id,
            personnel["id"],
            work_date,
            time_in,
            time_out,
            calculated_time[
                "lunch_hours"
            ],
            calculated_time[
                "total_hours"
            ],
            1 if is_double_time else 0,
            labor_snapshot[
                "pay_type_snapshot"
            ],
            labor_snapshot[
                "hourly_rate_snapshot"
            ],
            labor_snapshot[
                "overtime_multiplier_snapshot"
            ],
            labor_snapshot[
                "double_time_multiplier_snapshot"
            ],
            notes or None,
            (
                current_admin["id"]
                if current_admin
                else None
            ),
            now,
            now,
        ),
    )

    time_entry_id = cursor.lastrowid

    refresh_work_order_time_totals(
        connection,
        work_order_id,
    )

    refresh_personnel_week_time_classification(
        connection,
        personnel["id"],
        work_date,
    )

    connection.commit()
    connection.close()

    formatted_number = (
        format_work_order_number(
            work_order[
                "work_order_number"
            ]
        )
    )

    worker_name = (
        f"{personnel['first_name']} "
        f"{personnel['last_name']}"
    ).strip()

    write_audit_log(
        action="work_order_time_entry_created",
        category="work_orders",
        description=(
            f"A time entry for {worker_name} "
            f"was added to {formatted_number}."
        ),
        entity_type="work_order_time_entry",
        entity_id=time_entry_id,
    )

    flash(
        "Time entry added.",
        "success",
    )

    return redirect(
        url_for(
            "admin_work_order_detail",
            work_order_id=work_order_id,
        )
        + "#work-order-timesheet"
    )

@app.route(
    "/admin/work-orders/<int:work_order_id>/time-entries/"
    "<int:time_entry_id>/edit",
    methods=["POST"],
)
@admin_required
def admin_work_order_time_entry_edit(
    work_order_id,
    time_entry_id,
):
    validate_csrf_token()

    connection = get_db_connection()

    time_entry = connection.execute(
        """
        SELECT
            work_order_time_entries.*,
            work_orders.work_order_number
        FROM work_order_time_entries

        JOIN work_orders
            ON work_orders.id =
                work_order_time_entries.work_order_id

        WHERE work_order_time_entries.id = ?
          AND work_order_time_entries.work_order_id = ?
        """,
        (
            time_entry_id,
            work_order_id,
        ),
    ).fetchone()

    if time_entry is None:
        connection.close()
        abort(404)

    work_date = (
        request.form.get(
            "work_date",
            "",
        ).strip()
    )

    personnel_id_text = (
        request.form.get(
            "personnel_id",
            "",
        ).strip()
    )

    time_in = (
        request.form.get(
            "time_in",
            "",
        ).strip()
    )

    time_out = (
        request.form.get(
            "time_out",
            "",
        ).strip()
    )

    lunch_applies = bool(
        request.form.get(
            "lunch_applies"
        )
    )

    is_double_time = bool(
        request.form.get(
            "is_double_time"
        )
    )

    notes = (
        request.form.get(
            "notes",
            "",
        ).strip()
    )

    errors = []

    try:
        datetime.strptime(
            work_date,
            "%Y-%m-%d",
        )

    except ValueError:
        errors.append(
            "Enter a valid work date."
        )

    personnel = None

    try:
        personnel_id = int(
            personnel_id_text
        )

    except ValueError:
        personnel_id = None

    if personnel_id is not None:
        personnel = connection.execute(
            """
            SELECT *
            FROM company_personnel
            WHERE id = ?
              AND (
                    (
                        is_active = 1
                        AND is_time_worker = 1
                    )
                    OR id = ?
              )
            """,
            (
                personnel_id,
                time_entry[
                    "personnel_id"
                ],
            ),
        ).fetchone()

    if personnel is None:
        errors.append(
            (
                "Select a valid person for "
                "this time entry."
            )
        )

    parsed_time_in = None
    parsed_time_out = None

    try:
        parsed_time_in = datetime.strptime(
            time_in,
            "%H:%M",
        )

    except ValueError:
        errors.append(
            "Enter a valid Time In."
        )

    try:
        parsed_time_out = datetime.strptime(
            time_out,
            "%H:%M",
        )

    except ValueError:
        errors.append(
            "Enter a valid Time Out."
        )

    if (
        parsed_time_in is not None
        and parsed_time_out is not None
        and parsed_time_out <= parsed_time_in
    ):
        errors.append(
            (
                "Time Out must be later than "
                "Time In."
            )
        )

    if (
        lunch_applies
        and personnel is not None
        and work_date
    ):
        existing_lunch = connection.execute(
            """
            SELECT
                work_order_time_entries.id,
                work_orders.work_order_number
            FROM work_order_time_entries

            JOIN work_orders
                ON work_orders.id =
                    work_order_time_entries.work_order_id

            WHERE work_order_time_entries.personnel_id = ?
              AND work_order_time_entries.work_date = ?
              AND work_order_time_entries.lunch_hours > 0
              AND work_order_time_entries.id != ?
            LIMIT 1
            """,
            (
                personnel["id"],
                work_date,
                time_entry_id,
            ),
        ).fetchone()

        if existing_lunch is not None:
            errors.append(
                (
                    "This worker already has a "
                    "lunch deduction for this date "
                    "on "
                    + format_work_order_number(
                        existing_lunch[
                            "work_order_number"
                        ]
                    )
                    + "."
                )
            )

    if errors:
        connection.close()

        for error in errors:
            flash(
                error,
                "error",
            )

        return redirect(
            url_for(
                "admin_work_order_detail",
                work_order_id=work_order_id,
            )
            + "#work-order-timesheet"
        )

    calculated_time = (
        calculate_work_order_time(
            time_in,
            time_out,
            lunch_applies,
        )
    )

    now = current_timestamp()

    if (
        personnel["id"]
        != time_entry["personnel_id"]
    ):
        labor_snapshot = (
            get_personnel_labor_snapshot(
                personnel
            )
        )

    else:
        labor_snapshot = {
            "pay_type_snapshot": (
                time_entry[
                    "pay_type_snapshot"
                ]
            ),
            "hourly_rate_snapshot": (
                time_entry[
                    "hourly_rate_snapshot"
                ]
            ),
            "overtime_multiplier_snapshot": (
                time_entry[
                    "overtime_multiplier_snapshot"
                ]
            ),
            "double_time_multiplier_snapshot": (
                time_entry[
                    "double_time_multiplier_snapshot"
                ]
            ),
        }

    connection.execute(
        """
        UPDATE work_order_time_entries
        SET
            personnel_id = ?,
            work_date = ?,
            time_in = ?,
            time_out = ?,
            onsite_hours = 0,
            travel_hours = 0,
            lunch_hours = ?,
            total_hours = ?,
            is_double_time = ?,
            pay_type_snapshot = ?,
            hourly_rate_snapshot = ?,
            overtime_multiplier_snapshot = ?,
            double_time_multiplier_snapshot = ?,
            notes = ?,
            updated_at = ?
        WHERE id = ?
          AND work_order_id = ?
        """,
        (
            personnel["id"],
            work_date,
            time_in,
            time_out,
            calculated_time[
                "lunch_hours"
            ],
            calculated_time[
                "total_hours"
            ],
            1 if is_double_time else 0,
            labor_snapshot[
                "pay_type_snapshot"
            ],
            labor_snapshot[
                "hourly_rate_snapshot"
            ],
            labor_snapshot[
                "overtime_multiplier_snapshot"
            ],
            labor_snapshot[
                "double_time_multiplier_snapshot"
            ],
            notes or None,
            now,
            time_entry_id,
            work_order_id,
        ),
    )

    refresh_work_order_time_totals(
        connection,
        work_order_id,
    )

    refresh_personnel_week_time_classification(
        connection,
        time_entry["personnel_id"],
        time_entry["work_date"],
    )

    if (
        personnel["id"]
        != time_entry["personnel_id"]
        or work_date
        != time_entry["work_date"]
    ):
        refresh_personnel_week_time_classification(
            connection,
            personnel["id"],
            work_date,
        )

    connection.commit()
    connection.close()

    formatted_number = (
        format_work_order_number(
            time_entry[
                "work_order_number"
            ]
        )
    )

    write_audit_log(
        action="work_order_time_entry_updated",
        category="work_orders",
        description=(
            "A time entry was updated on "
            f"{formatted_number}."
        ),
        entity_type="work_order_time_entry",
        entity_id=time_entry_id,
    )

    flash(
        "Time entry updated.",
        "success",
    )

    return redirect(
        url_for(
            "admin_work_order_detail",
            work_order_id=work_order_id,
        )
        + "#work-order-timesheet"
    )

@app.route(
    "/admin/work-orders/<int:work_order_id>/time-entries/"
    "<int:time_entry_id>/delete",
    methods=["POST"],
)
@admin_required
def admin_work_order_time_entry_delete(
    work_order_id,
    time_entry_id,
):
    validate_csrf_token()

    connection = get_db_connection()

    time_entry = connection.execute(
        """
        SELECT
            work_order_time_entries.*,
            work_orders.work_order_number,
            company_personnel.first_name,
            company_personnel.last_name

        FROM work_order_time_entries

        JOIN work_orders
            ON work_orders.id =
                work_order_time_entries.work_order_id

        JOIN company_personnel
            ON company_personnel.id =
                work_order_time_entries.personnel_id

        WHERE work_order_time_entries.id = ?
          AND work_order_time_entries.work_order_id = ?
        """,
        (
            time_entry_id,
            work_order_id,
        ),
    ).fetchone()

    if time_entry is None:
        connection.close()
        abort(404)

    connection.execute(
        """
        DELETE FROM work_order_time_entries
        WHERE id = ?
          AND work_order_id = ?
        """,
        (
            time_entry_id,
            work_order_id,
        ),
    )

    refresh_work_order_time_totals(
        connection,
        work_order_id,
    )

    refresh_personnel_week_time_classification(
        connection,
        time_entry["personnel_id"],
        time_entry["work_date"],
    )

    connection.commit()
    connection.close()

    formatted_number = (
        format_work_order_number(
            time_entry[
                "work_order_number"
            ]
        )
    )

    worker_name = (
        f"{time_entry['first_name']} "
        f"{time_entry['last_name']}"
    ).strip()

    write_audit_log(
        action="work_order_time_entry_deleted",
        category="work_orders",
        description=(
            f"A time entry for {worker_name} "
            f"was deleted from {formatted_number}."
        ),
        entity_type="work_order_time_entry",
        entity_id=time_entry_id,
    )

    flash(
        "Time entry deleted.",
        "success",
    )

    return redirect(
        url_for(
            "admin_work_order_detail",
            work_order_id=work_order_id,
        )
        + "#work-order-timesheet"
    )

@app.route("/admin/website")
@admin_required
def admin_website_dashboard():
    connection = get_db_connection()

    # ---------------------------------------------------------
    # WEBSITE PROJECTS
    # ---------------------------------------------------------

    project_count = connection.execute(
        """
        SELECT COUNT(*) AS total
        FROM projects
        """
    ).fetchone()["total"]

    published_count = connection.execute(
        """
        SELECT COUNT(*) AS total
        FROM projects
        WHERE status = 'published'
        """
    ).fetchone()["total"]

    draft_count = connection.execute(
        """
        SELECT COUNT(*) AS total
        FROM projects
        WHERE status = 'draft'
        """
    ).fetchone()["total"]

    featured_project = connection.execute(
        """
        SELECT id, title
        FROM projects
        WHERE is_featured = 1
        LIMIT 1
        """
    ).fetchone()


    # ---------------------------------------------------------
    # LEARNING CENTER
    # ---------------------------------------------------------

    article_count = connection.execute(
        """
        SELECT COUNT(*) AS total
        FROM learning_articles
        """
    ).fetchone()["total"]

    published_article_count = connection.execute(
        f"""
        SELECT COUNT(*) AS total
        FROM learning_articles
        WHERE {public_article_sql()}
        """
    ).fetchone()["total"]

    article_draft_count = connection.execute(
        """
        SELECT COUNT(*) AS total
        FROM learning_articles
        WHERE status = 'draft'
        """
    ).fetchone()["total"]

    scheduled_article_count = connection.execute(
        f"SELECT COUNT(*) AS total FROM learning_articles WHERE {scheduled_article_sql()}"
    ).fetchone()["total"]

    topic_count = connection.execute(
        """
        SELECT COUNT(*) AS total
        FROM learning_topics
        """
    ).fetchone()["total"]


    # ---------------------------------------------------------
    # USERS & SECURITY
    # ---------------------------------------------------------

    admin_count = connection.execute(
        """
        SELECT COUNT(*) AS total
        FROM admin_users
        """
    ).fetchone()["total"]

    active_admin_count = connection.execute(
        """
        SELECT COUNT(*) AS total
        FROM admin_users
        WHERE is_active = 1
          AND account_status = 'active'
        """
    ).fetchone()["total"]

    frozen_admin_count = connection.execute(
        """
        SELECT COUNT(*) AS total
        FROM admin_users
        WHERE account_status = 'frozen'
        """
    ).fetchone()["total"]

    disabled_admin_count = connection.execute(
        """
        SELECT COUNT(*) AS total
        FROM admin_users
        WHERE account_status = 'disabled'
        """
    ).fetchone()["total"]

    mfa_protected_admin_count = connection.execute(
        """
        SELECT COUNT(*) AS total
        FROM admin_users
        WHERE is_active = 1
          AND account_status = 'active'
          AND mfa_enabled = 1
          AND mfa_reset_required = 0
        """
    ).fetchone()["total"]


    # ---------------------------------------------------------
    # WEBSITE STATUS
    # ---------------------------------------------------------

    hero_slides = connection.execute(
        """
        SELECT *
        FROM homepage_hero_slides
        ORDER BY display_order ASC, id ASC
        """
    ).fetchall()

    active_hero_count = sum(
        1
        for slide in hero_slides
        if slide["is_active"]
    )

    site_settings = connection.execute(
        """
        SELECT
            site_settings.*,
            admin_users.first_name AS updated_by_first_name,
            admin_users.last_name AS updated_by_last_name
        FROM site_settings
        LEFT JOIN admin_users
            ON admin_users.id = site_settings.updated_by
        WHERE site_settings.id = 1
        """
    ).fetchone()

    latest_project_update = connection.execute(
        """
        SELECT MAX(updated_at) AS updated_at
        FROM projects
        """
    ).fetchone()["updated_at"]

    latest_hero_update = connection.execute(
        """
        SELECT MAX(updated_at) AS updated_at
        FROM homepage_hero_slides
        """
    ).fetchone()["updated_at"]

    latest_article_update = connection.execute(
        """
        SELECT MAX(updated_at) AS updated_at
        FROM learning_articles
        """
    ).fetchone()["updated_at"]

    connection.close()


    # ---------------------------------------------------------
    # DERIVED WEBSITE STATUS
    # ---------------------------------------------------------

    update_candidates = [
        (
            site_settings["updated_at"]
            if site_settings
            else None
        ),
        latest_project_update,
        latest_hero_update,
        latest_article_update,
    ]

    update_candidates = [
        value
        for value in update_candidates
        if value
    ]

    website_last_updated = (
        max(update_candidates)
        if update_candidates
        else None
    )

    company_information_complete = bool(
        site_settings
        and site_settings["public_name"]
        and site_settings["legal_name"]
        and site_settings["service_area_summary"]
    )

    contact_information_complete = bool(
        site_settings
        and site_settings["phone_display"]
        and site_settings["phone_link"]
        and site_settings["public_email"]
    )

    homepage_ready = bool(
        active_hero_count
        and contact_information_complete
    )

    social_connections = {
        "Facebook": bool(
            site_settings
            and site_settings["facebook_url"]
        ),
        "Instagram": bool(
            site_settings
            and site_settings["instagram_url"]
        ),
        "LinkedIn": bool(
            site_settings
            and site_settings["linkedin_url"]
        ),
        "YouTube": bool(
            site_settings
            and site_settings["youtube_url"]
        ),
    }

    return render_template(
        "admin_website.html",
        project_count=project_count,
        published_count=published_count,
        draft_count=draft_count,
        featured_project=featured_project,
        article_count=article_count,
        published_article_count=published_article_count,
        scheduled_article_count=scheduled_article_count,
        article_draft_count=article_draft_count,
        topic_count=topic_count,
        admin_count=admin_count,
        active_admin_count=active_admin_count,
        frozen_admin_count=frozen_admin_count,
        disabled_admin_count=disabled_admin_count,
        mfa_protected_admin_count=mfa_protected_admin_count,
        hero_slides=hero_slides,
        active_hero_count=active_hero_count,
        max_hero_slides=MAX_HOMEPAGE_HERO_SLIDES,
        site_settings=site_settings,
        social_connections=social_connections,
        company_information_complete=company_information_complete,
        contact_information_complete=contact_information_complete,
        homepage_ready=homepage_ready,
        website_last_updated=website_last_updated,
    )

@app.route("/admin/website/company-settings", methods=["POST"])
@admin_required
def admin_company_settings_update():
    validate_csrf_token()

    public_name = request.form.get("public_name", "").strip()
    legal_name = request.form.get("legal_name", "").strip()
    phone_display = request.form.get("phone_display", "").strip()
    phone_link = request.form.get("phone_link", "").strip()
    public_email = request.form.get("public_email", "").strip()
    address_line_1 = request.form.get("address_line_1", "").strip()
    address_line_2 = request.form.get("address_line_2", "").strip()
    service_area_summary = request.form.get("service_area_summary", "").strip()
    facebook_url = request.form.get("facebook_url", "").strip()
    instagram_url = request.form.get("instagram_url", "").strip()
    linkedin_url = request.form.get("linkedin_url", "").strip()
    youtube_url = request.form.get("youtube_url", "").strip()

    if not public_name or not legal_name or not phone_display or not phone_link or not public_email:
        flash("Company name, legal name, phone, phone link, and email are required.", "error")
        return redirect(url_for("admin_website_dashboard") + "#company-information")

    current_admin = get_current_admin_user()
    now = current_timestamp()
    connection = get_db_connection()
    connection.execute(
        """
        UPDATE site_settings
        SET public_name = ?, legal_name = ?, phone_display = ?,
            phone_link = ?, public_email = ?, address_line_1 = ?,
            address_line_2 = ?, service_area_summary = ?,
            facebook_url = ?, instagram_url = ?, linkedin_url = ?,
            youtube_url = ?, updated_at = ?, updated_by = ?
        WHERE id = 1
        """,
        (
            public_name, legal_name, phone_display, phone_link, public_email,
            address_line_1, address_line_2, service_area_summary,
            facebook_url, instagram_url, linkedin_url, youtube_url,
            now, current_admin["id"] if current_admin else None,
        ),
    )
    connection.commit()
    connection.close()

    flash("Company and contact information updated.", "success")
    return redirect(url_for("admin_website_dashboard") + "#company-information")


@app.route("/admin/website/hero-slides/upload", methods=["POST"])
@admin_required
def admin_homepage_hero_slide_upload():
    validate_csrf_token()
    connection = get_db_connection()

    slide_count = connection.execute(
        "SELECT COUNT(*) AS total FROM homepage_hero_slides"
    ).fetchone()["total"]

    if slide_count >= MAX_HOMEPAGE_HERO_SLIDES:
        connection.close()
        flash(
            f"The homepage rotation can contain up to {MAX_HOMEPAGE_HERO_SLIDES} photos. "
            "Remove an older photo before adding another.",
            "error",
        )
        return redirect(url_for("admin_website_dashboard"))

    uploaded_file = request.files.get("hero_image")
    if uploaded_file is None or not uploaded_file.filename:
        connection.close()
        flash("Choose a photo to upload.", "error")
        return redirect(url_for("admin_website_dashboard"))

    stored_filename = save_homepage_hero_image(uploaded_file)
    if stored_filename is None:
        connection.close()
        flash("Use a JPG, JPEG, PNG, or WebP image.", "error")
        return redirect(url_for("admin_website_dashboard"))

    project_title = request.form.get("project_title", "").strip()
    location = request.form.get("location", "").strip()
    alt_text = request.form.get("alt_text", "").strip()

    if not project_title or not location:
        connection.close()
        remove_public_website_upload(stored_filename)
        flash("Enter both a project title and a location.", "error")
        return redirect(url_for("admin_website_dashboard"))
    admin_user = get_current_admin_user()
    now = current_timestamp()

    next_order = connection.execute(
        "SELECT COALESCE(MAX(display_order), -1) + 1 AS next_order FROM homepage_hero_slides"
    ).fetchone()["next_order"]

    cursor = connection.execute(
        """
        INSERT INTO homepage_hero_slides (
            filename, alt_text, caption, project_title, location,
            display_order, is_active, is_builtin, created_at, updated_at,
            created_by, updated_by
        )
        VALUES (?, ?, '', ?, ?, ?, 1, 0, ?, ?, ?, ?)
        """,
        (
            stored_filename, alt_text, project_title, location, next_order,
            now, now, admin_user["id"], admin_user["id"],
        ),
    )
    slide_id = cursor.lastrowid
    connection.commit()
    connection.close()

    write_audit_log(
        action="homepage_hero_slide_added",
        category="website",
        description="Added a photo to the homepage hero rotation.",
        entity_type="homepage_hero_slide",
        entity_id=slide_id,
    )
    flash("Homepage hero photo added.", "success")
    return redirect(url_for("admin_website_dashboard"))


@app.route("/admin/website/hero-slides/<int:slide_id>/update", methods=["POST"])
@admin_required
def admin_homepage_hero_slide_update(slide_id):
    validate_csrf_token()
    connection = get_db_connection()
    slide = connection.execute(
        "SELECT * FROM homepage_hero_slides WHERE id = ?",
        (slide_id,),
    ).fetchone()

    if slide is None:
        connection.close()
        abort(404)

    project_title = request.form.get("project_title", "").strip()
    location = request.form.get("location", "").strip()
    alt_text = request.form.get("alt_text", "").strip()
    is_active = 1 if request.form.get("is_active") else 0

    if not project_title or not location:
        connection.close()
        flash("Enter both a project title and a location.", "error")
        return redirect(url_for("admin_website_dashboard"))

    active_count = connection.execute(
        "SELECT COUNT(*) AS total FROM homepage_hero_slides WHERE is_active = 1"
    ).fetchone()["total"]
    if slide["is_active"] and not is_active and active_count <= 1:
        connection.close()
        flash("At least one homepage hero photo must remain active.", "error")
        return redirect(url_for("admin_website_dashboard"))

    admin_user = get_current_admin_user()
    connection.execute(
        """
        UPDATE homepage_hero_slides
        SET project_title = ?, location = ?, caption = '', alt_text = ?,
            is_active = ?, updated_at = ?, updated_by = ?
        WHERE id = ?
        """,
        (
            project_title, location, alt_text, is_active, current_timestamp(),
            admin_user["id"], slide_id,
        ),
    )
    connection.commit()
    connection.close()

    flash("Hero photo details updated.", "success")
    return redirect(url_for("admin_website_dashboard"))


@app.route("/admin/website/hero-slides/<int:slide_id>/move/<direction>", methods=["POST"])
@admin_required
def admin_homepage_hero_slide_move(slide_id, direction):
    validate_csrf_token()
    if direction not in {"up", "down"}:
        abort(404)

    connection = get_db_connection()
    normalize_hero_slide_order(connection)
    slides = connection.execute(
        "SELECT id, display_order FROM homepage_hero_slides ORDER BY display_order ASC"
    ).fetchall()
    ids = [slide["id"] for slide in slides]

    if slide_id not in ids:
        connection.close()
        abort(404)

    current_index = ids.index(slide_id)
    target_index = current_index - 1 if direction == "up" else current_index + 1

    if 0 <= target_index < len(ids):
        current = slides[current_index]
        target = slides[target_index]
        connection.execute(
            "UPDATE homepage_hero_slides SET display_order = ? WHERE id = ?",
            (target["display_order"], current["id"]),
        )
        connection.execute(
            "UPDATE homepage_hero_slides SET display_order = ? WHERE id = ?",
            (current["display_order"], target["id"]),
        )
        connection.commit()

    connection.close()
    return redirect(url_for("admin_website_dashboard"))


@app.route("/admin/website/hero-slides/<int:slide_id>/delete", methods=["POST"])
@admin_required
def admin_homepage_hero_slide_delete(slide_id):
    validate_csrf_token()
    connection = get_db_connection()
    slide = connection.execute(
        "SELECT * FROM homepage_hero_slides WHERE id = ?",
        (slide_id,),
    ).fetchone()

    if slide is None:
        connection.close()
        abort(404)

    slide_count = connection.execute(
        "SELECT COUNT(*) AS total FROM homepage_hero_slides"
    ).fetchone()["total"]
    if slide_count <= 1:
        connection.close()
        flash("At least one homepage hero photo must remain.", "error")
        return redirect(url_for("admin_website_dashboard"))

    connection.execute("DELETE FROM homepage_hero_slides WHERE id = ?", (slide_id,))
    normalize_hero_slide_order(connection)
    connection.commit()
    connection.close()

    if not slide["is_builtin"] and slide["filename"].startswith("uploads/homepage_hero/"):
        remove_public_website_upload(slide["filename"])

    write_audit_log(
        action="homepage_hero_slide_deleted",
        category="website",
        description="Removed a photo from the homepage hero rotation.",
        entity_type="homepage_hero_slide",
        entity_id=slide_id,
    )
    flash("Homepage hero photo removed.", "success")
    return redirect(url_for("admin_website_dashboard"))


@app.route("/admin/website/projects")
@admin_required
def admin_projects():
    connection = get_db_connection()

    projects = connection.execute(
        """
        SELECT *
        FROM projects
        ORDER BY
            is_featured DESC,
            display_order ASC,
            created_at DESC
        """
    ).fetchall()

    connection.close()

    return render_template(
        "admin_projects.html",
        projects=projects,
    )


@app.route(
    "/admin/website/projects/new",
    methods=["GET", "POST"],
)
@admin_required
def admin_project_new():
    if request.method == "POST":
        validate_csrf_token()
        project_data = get_project_form_data()

        if not project_data["title"]:
            flash("Project title is required.", "error")

            return render_template(
                "admin_project_form.html",
                project=None,
                form_data=project_data,
                page_heading="Add Project",
            )

        try:
            display_order = int(project_data["display_order"] or 0)
        except ValueError:
            display_order = 0

        connection = get_db_connection()
        slug = create_unique_project_slug(
            connection,
            project_data["title"],
        )

        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        published_at = None

        if project_data["status"] == "published":
            published_at = now

        if project_data["is_featured"]:
            connection.execute(
                """
                UPDATE projects
                SET is_featured = 0
                """
            )

        cursor = connection.execute(
            """
            INSERT INTO projects (
                title,
                slug,
                project_type,
                location_city,
                location_state,
                roofing_system,
                manufacturer,
                panel_profile,
                color,
                scope,
                completion_date,
                short_description,
                full_description,
                status,
                is_featured,
                display_order,
                created_at,
                updated_at,
                published_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                project_data["title"],
                slug,
                project_data["project_type"],
                project_data["location_city"],
                project_data["location_state"],
                project_data["roofing_system"],
                project_data["manufacturer"],
                project_data["panel_profile"],
                project_data["color"],
                project_data["scope"],
                project_data["completion_date"],
                project_data["short_description"],
                project_data["full_description"],
                project_data["status"],
                project_data["is_featured"],
                display_order,
                now,
                now,
                published_at,
            ),
        )

        project_id = cursor.lastrowid

        connection.commit()
        connection.close()

        flash("The project was created.", "success")

        return redirect(
            url_for(
                "admin_project_edit",
                project_id=project_id,
            )
        )

    return render_template(
        "admin_project_form.html",
        project=None,
        form_data=None,
        page_heading="Add Project",
    )


@app.route(
    "/admin/website/projects/<int:project_id>/edit",
    methods=["GET", "POST"],
)
@admin_required
def admin_project_edit(project_id):
    connection = get_db_connection()

    project = connection.execute(
        """
        SELECT *
        FROM projects
        WHERE id = ?
        """,
        (project_id,),
    ).fetchone()

    if project is None:
        connection.close()
        abort(404)

    project_images = get_project_images(connection, project_id)

    if request.method == "POST":
        validate_csrf_token()
        project_data = get_project_form_data()

        if not project_data["title"]:
            connection.close()

            flash("Project title is required.", "error")

            return render_template(
                "admin_project_form.html",
                project=project,
                form_data=project_data,
                page_heading="Edit Project",
                project_images=project_images,
            )

        try:
            display_order = int(project_data["display_order"] or 0)
        except ValueError:
            display_order = 0

        slug = create_unique_project_slug(
            connection,
            project_data["title"],
            project_id=project_id,
        )

        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        published_at = project["published_at"]

        if (
            project_data["status"] == "published"
            and not published_at
        ):
            published_at = now

        if project_data["status"] == "draft":
            published_at = None

        if project_data["is_featured"]:
            connection.execute(
                """
                UPDATE projects
                SET is_featured = 0
                WHERE id != ?
                """,
                (project_id,),
            )

        connection.execute(
            """
            UPDATE projects
            SET
                title = ?,
                slug = ?,
                project_type = ?,
                location_city = ?,
                location_state = ?,
                roofing_system = ?,
                manufacturer = ?,
                panel_profile = ?,
                color = ?,
                scope = ?,
                completion_date = ?,
                short_description = ?,
                full_description = ?,
                status = ?,
                is_featured = ?,
                display_order = ?,
                updated_at = ?,
                published_at = ?
            WHERE id = ?
            """,
            (
                project_data["title"],
                slug,
                project_data["project_type"],
                project_data["location_city"],
                project_data["location_state"],
                project_data["roofing_system"],
                project_data["manufacturer"],
                project_data["panel_profile"],
                project_data["color"],
                project_data["scope"],
                project_data["completion_date"],
                project_data["short_description"],
                project_data["full_description"],
                project_data["status"],
                project_data["is_featured"],
                display_order,
                now,
                published_at,
                project_id,
            ),
        )

        connection.commit()
        connection.close()

        flash("The project was updated.", "success")

        return redirect(
            url_for(
                "admin_project_edit",
                project_id=project_id,
            )
        )

    connection.close()

    return render_template(
        "admin_project_form.html",
        project=project,
        form_data=None,
        page_heading="Edit Project",
        project_images=project_images,
    )


@app.route(
    "/admin/website/projects/<int:project_id>/images/upload",
    methods=["POST"],
)
@admin_required
def admin_project_images_upload(project_id):
    validate_csrf_token()

    connection = get_db_connection()
    project = connection.execute(
        "SELECT id, title FROM projects WHERE id = ?",
        (project_id,),
    ).fetchone()

    if project is None:
        connection.close()
        abort(404)

    uploaded_files = request.files.getlist("project_images")
    uploaded_files = [file for file in uploaded_files if file and file.filename]

    if not uploaded_files:
        connection.close()
        flash("Choose at least one photo to upload.", "error")
        return redirect(url_for("admin_project_edit", project_id=project_id))

    invalid_files = [
        file.filename
        for file in uploaded_files
        if not allowed_image_file(file.filename)
    ]

    if invalid_files:
        connection.close()
        flash(
            "Only JPG, JPEG, PNG, and WebP images can be uploaded.",
            "error",
        )
        return redirect(url_for("admin_project_edit", project_id=project_id))

    upload_directory = get_project_upload_directory(project_id)
    os.makedirs(upload_directory, exist_ok=True)

    current_count = connection.execute(
        "SELECT COUNT(*) AS total FROM project_images WHERE project_id = ?",
        (project_id,),
    ).fetchone()["total"]

    highest_order = connection.execute(
        """
        SELECT COALESCE(MAX(display_order), -1) AS highest_order
        FROM project_images
        WHERE project_id = ?
        """,
        (project_id,),
    ).fetchone()["highest_order"]

    now = current_timestamp()
    uploaded_count = 0

    for index, uploaded_file in enumerate(uploaded_files, start=1):
        original_name = secure_filename(uploaded_file.filename)
        extension = original_name.rsplit(".", 1)[1].lower()
        stored_name = f"{secrets.token_hex(16)}.{extension}"
        absolute_path = os.path.join(upload_directory, stored_name)
        relative_path = f"uploads/projects/{project_id}/{stored_name}"

        uploaded_file.save(absolute_path)

        connection.execute(
            """
            INSERT INTO project_images (
                project_id,
                filename,
                alt_text,
                caption,
                display_order,
                is_cover,
                created_at
            )
            VALUES (?, ?, ?, '', ?, ?, ?)
            """,
            (
                project_id,
                relative_path,
                project["title"],
                highest_order + index,
                1 if current_count == 0 and uploaded_count == 0 else 0,
                now,
            ),
        )
        uploaded_count += 1

    connection.commit()
    connection.close()

    write_audit_log(
        action="project_images_uploaded",
        category="content",
        description=(
            f'{uploaded_count} photo(s) uploaded to "{project["title"]}".'
        ),
        entity_type="project",
        entity_id=project_id,
    )

    flash(f"{uploaded_count} project photo(s) uploaded.", "success")
    return redirect(url_for("admin_project_edit", project_id=project_id))



@app.route(
    "/admin/website/projects/<int:project_id>/images/<int:image_id>/update",
    methods=["POST"],
)
@admin_required
def admin_project_image_update(project_id, image_id):
    validate_csrf_token()

    alt_text = request.form.get("alt_text", "").strip()
    caption = request.form.get("caption", "").strip()

    if len(alt_text) > 250:
        flash("Alt text must be 250 characters or fewer.", "error")
        return redirect(url_for("admin_project_edit", project_id=project_id))

    if len(caption) > 300:
        flash("Photo captions must be 300 characters or fewer.", "error")
        return redirect(url_for("admin_project_edit", project_id=project_id))

    connection = get_db_connection()
    image = connection.execute(
        """
        SELECT project_images.id, projects.title
        FROM project_images
        JOIN projects
            ON projects.id = project_images.project_id
        WHERE project_images.id = ?
          AND project_images.project_id = ?
        """,
        (image_id, project_id),
    ).fetchone()

    if image is None:
        connection.close()
        abort(404)

    connection.execute(
        """
        UPDATE project_images
        SET alt_text = ?, caption = ?
        WHERE id = ?
          AND project_id = ?
        """,
        (alt_text, caption, image_id, project_id),
    )
    connection.commit()
    connection.close()

    write_audit_log(
        action="project_image_details_updated",
        category="content",
        description=(
            f'Updated photo details for an image in "{image["title"]}".'
        ),
        entity_type="project_image",
        entity_id=image_id,
    )

    flash("Photo details updated.", "success")
    return redirect(url_for("admin_project_edit", project_id=project_id))


@app.route(
    "/admin/website/projects/<int:project_id>/images/<int:image_id>/move/<direction>",
    methods=["POST"],
)
@admin_required
def admin_project_image_move(project_id, image_id, direction):
    validate_csrf_token()

    if direction not in {"up", "down"}:
        abort(404)

    connection = get_db_connection()

    project = connection.execute(
        "SELECT id FROM projects WHERE id = ?",
        (project_id,),
    ).fetchone()

    if project is None:
        connection.close()
        abort(404)

    normalize_project_image_order(connection, project_id)

    images = connection.execute(
        """
        SELECT id, display_order
        FROM project_images
        WHERE project_id = ?
        ORDER BY display_order ASC, id ASC
        """,
        (project_id,),
    ).fetchall()

    image_ids = [image["id"] for image in images]

    if image_id not in image_ids:
        connection.close()
        abort(404)

    current_index = image_ids.index(image_id)
    target_index = current_index - 1 if direction == "up" else current_index + 1

    if 0 <= target_index < len(images):
        current_image = images[current_index]
        target_image = images[target_index]

        connection.execute(
            """
            UPDATE project_images
            SET display_order = ?
            WHERE id = ?
              AND project_id = ?
            """,
            (target_image["display_order"], current_image["id"], project_id),
        )
        connection.execute(
            """
            UPDATE project_images
            SET display_order = ?
            WHERE id = ?
              AND project_id = ?
            """,
            (current_image["display_order"], target_image["id"], project_id),
        )
        connection.commit()

    connection.close()

    flash("Photo order updated.", "success")
    return redirect(url_for("admin_project_edit", project_id=project_id))


@app.route(
    "/admin/website/projects/<int:project_id>/images/<int:image_id>/cover",
    methods=["POST"],
)
@admin_required
def admin_project_image_cover(project_id, image_id):
    validate_csrf_token()

    connection = get_db_connection()
    image = connection.execute(
        """
        SELECT id
        FROM project_images
        WHERE id = ? AND project_id = ?
        """,
        (image_id, project_id),
    ).fetchone()

    if image is None:
        connection.close()
        abort(404)

    connection.execute(
        "UPDATE project_images SET is_cover = 0 WHERE project_id = ?",
        (project_id,),
    )
    connection.execute(
        "UPDATE project_images SET is_cover = 1 WHERE id = ?",
        (image_id,),
    )
    connection.commit()
    connection.close()

    flash("The project cover photo was updated.", "success")
    return redirect(url_for("admin_project_edit", project_id=project_id))


@app.route(
    "/admin/website/projects/<int:project_id>/images/<int:image_id>/delete",
    methods=["POST"],
)
@admin_required
def admin_project_image_delete(project_id, image_id):
    validate_csrf_token()

    connection = get_db_connection()
    image = connection.execute(
        """
        SELECT *
        FROM project_images
        WHERE id = ? AND project_id = ?
        """,
        (image_id, project_id),
    ).fetchone()

    if image is None:
        connection.close()
        abort(404)

    was_cover = bool(image["is_cover"])
    connection.execute("DELETE FROM project_images WHERE id = ?", (image_id,))

    if was_cover:
        replacement = connection.execute(
            """
            SELECT id
            FROM project_images
            WHERE project_id = ?
            ORDER BY display_order ASC, id ASC
            LIMIT 1
            """,
            (project_id,),
        ).fetchone()
        if replacement:
            connection.execute(
                "UPDATE project_images SET is_cover = 1 WHERE id = ?",
                (replacement["id"],),
            )

    normalize_project_image_order(connection, project_id)
    connection.commit()
    connection.close()

    remove_public_website_upload(image["filename"])

    flash("The project photo was deleted.", "success")
    return redirect(url_for("admin_project_edit", project_id=project_id))


@app.route(
    "/admin/website/projects/<int:project_id>/delete",
    methods=["POST"],
)
@admin_required
def admin_project_delete(project_id):
    validate_csrf_token()

    connection = get_db_connection()

    project = connection.execute(
        """
        SELECT id, title
        FROM projects
        WHERE id = ?
        """,
        (project_id,),
    ).fetchone()

    if project is None:
        connection.close()
        abort(404)

    connection.execute(
        """
        DELETE FROM projects
        WHERE id = ?
        """,
        (project_id,),
    )

    connection.commit()
    connection.close()

    for project_upload_directory in (
        get_project_upload_directory(project_id),
        os.path.join(LEGACY_WEBSITE_UPLOAD_ROOT, "projects", str(project_id)),
    ):
        if os.path.isdir(project_upload_directory):
            shutil.rmtree(project_upload_directory)

    flash(
        f'"{project["title"]}" was deleted.',
        "success",
    )

    return redirect(url_for("admin_projects"))



# =========================================================
# PHASE 7B: LEARNING CENTER TOPIC LIBRARY
# =========================================================

LEARNING_ARTICLE_TYPES = (
    "Roofing Education",
    "Frequently Asked Roofing Questions",
    "Project Spotlight",
    "Industry News",
)
LEARNING_SEARCH_INTENTS = (
    "Informational",
    "Educational",
    "Buying Guide",
    "FAQ",
    "Case Study",
    "Industry News",
)


def ensure_learning_center_schema():
    connection = get_db_connection()
    connection.execute("BEGIN IMMEDIATE")
    now = datetime.now(UTC).isoformat(timespec="seconds")

    # Keep the original category table long enough to migrate existing data.
    connection.execute(
        """
        CREATE TABLE IF NOT EXISTS article_categories (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL UNIQUE,
            slug TEXT NOT NULL UNIQUE,
            display_order INTEGER NOT NULL DEFAULT 0,
            is_active INTEGER NOT NULL DEFAULT 1,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        )
        """
    )
    connection.execute(
        """
        CREATE TABLE IF NOT EXISTS learning_articles (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            title TEXT NOT NULL,
            slug TEXT NOT NULL UNIQUE,
            summary TEXT,
            body TEXT,
            article_type TEXT NOT NULL DEFAULT 'Roofing Education',
            category_id INTEGER,
            search_intent TEXT NOT NULL DEFAULT 'Informational',
            status TEXT NOT NULL DEFAULT 'draft',
            is_featured INTEGER NOT NULL DEFAULT 0,
            featured_image_url TEXT,
            featured_image_alt_text TEXT,
            seo_title TEXT,
            seo_description TEXT,
            focus_keyword TEXT,
            canonical_url TEXT,
            social_image_url TEXT,
            published_at TEXT,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            FOREIGN KEY (category_id)
                REFERENCES article_categories (id)
                ON DELETE SET NULL
        )
        """
    )
    connection.execute(
        """
        CREATE TABLE IF NOT EXISTS learning_topics (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL UNIQUE COLLATE NOCASE,
            slug TEXT NOT NULL UNIQUE,
            seo_phrase TEXT,
            display_order INTEGER NOT NULL DEFAULT 0,
            is_active INTEGER NOT NULL DEFAULT 1,
            show_as_public_filter INTEGER NOT NULL DEFAULT 1,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        )
        """
    )
    connection.execute(
        """
        CREATE TABLE IF NOT EXISTS learning_article_topics (
            article_id INTEGER NOT NULL,
            topic_id INTEGER NOT NULL,
            created_at TEXT NOT NULL,
            PRIMARY KEY (article_id, topic_id),
            FOREIGN KEY (article_id)
                REFERENCES learning_articles (id)
                ON DELETE CASCADE,
            FOREIGN KEY (topic_id)
                REFERENCES learning_topics (id)
                ON DELETE CASCADE
        )
        """
    )

    columns = {row["name"] for row in connection.execute("PRAGMA table_info(learning_articles)")}
    if "publish_at_utc" not in columns:
        connection.execute("ALTER TABLE learning_articles ADD COLUMN publish_at_utc TEXT")
    if "body_format" not in columns:
        connection.execute("ALTER TABLE learning_articles ADD COLUMN body_format TEXT NOT NULL DEFAULT 'legacy'")

    connection.execute(
        """
        CREATE TABLE IF NOT EXISTS homepage_announcements (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            title TEXT NOT NULL,
            message TEXT NOT NULL,
            theme TEXT NOT NULL DEFAULT 'standard',
            link_text TEXT NOT NULL DEFAULT '',
            link_url TEXT NOT NULL DEFAULT '',
            is_enabled INTEGER NOT NULL DEFAULT 0,
            starts_at_utc TEXT,
            ends_at_utc TEXT,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        )
        """
    )

    default_topics = (
        ("Commercial Roofing", "commercial-roofing", "commercial roofing", 10),
        ("Residential Roofing", "residential-roofing", "residential roofing", 20),
        ("Roof Inspections", "roof-inspections", "roof inspection", 30),
        ("Roof Repair", "roof-repair", "roof repair", 40),
        ("Roof Restoration & Coatings", "roof-restoration-coatings", "roof restoration and coatings", 50),
        ("Roof Replacement", "roof-replacement", "roof replacement", 60),
        ("Metal Roofing", "metal-roofing", "metal roofing", 70),
        ("Flat & Low-Slope Roofing", "flat-low-slope-roofing", "flat and low-slope roofing", 80),
        ("Shingle Roofing", "shingle-roofing", "shingle roofing", 90),
        ("Preventive Maintenance", "preventive-maintenance", "preventive roof maintenance", 100),
        ("Leaks & Storm Damage", "leaks-storm-damage", "roof leaks and storm damage", 110),
        ("Roofing Warranties", "roofing-warranties", "roofing warranties", 120),
    )
    for name, slug, seo_phrase, display_order in default_topics:
        connection.execute(
            """
            INSERT OR IGNORE INTO learning_topics (
                name, slug, seo_phrase, display_order,
                is_active, show_as_public_filter, created_at, updated_at
            )
            VALUES (?, ?, ?, ?, 1, 1, ?, ?)
            """,
            (name, slug, seo_phrase, display_order, now, now),
        )

    # Migrate every existing category into the Topic Library.
    legacy_categories = connection.execute(
        "SELECT * FROM article_categories ORDER BY display_order, id"
    ).fetchall()
    for category in legacy_categories:
        connection.execute(
            """
            INSERT OR IGNORE INTO learning_topics (
                name, slug, seo_phrase, display_order,
                is_active, show_as_public_filter, created_at, updated_at
            )
            VALUES (?, ?, ?, ?, ?, 1, ?, ?)
            """,
            (
                category["name"],
                category["slug"],
                category["name"].lower(),
                category["display_order"],
                category["is_active"],
                category["created_at"],
                category["updated_at"],
            ),
        )
        topic = connection.execute(
            "SELECT id FROM learning_topics WHERE name = ? COLLATE NOCASE",
            (category["name"],),
        ).fetchone()
        if topic:
            articles = connection.execute(
                "SELECT id FROM learning_articles WHERE category_id = ?",
                (category["id"],),
            ).fetchall()
            for article in articles:
                connection.execute(
                    """
                    INSERT OR IGNORE INTO learning_article_topics (
                        article_id, topic_id, created_at
                    )
                    VALUES (?, ?, ?)
                    """,
                    (article["id"], topic["id"], now),
                )

    connection.execute(
        """
        UPDATE learning_articles
        SET article_type = 'Frequently Asked Roofing Questions'
        WHERE article_type = 'Ask the Roofer'
        """
    )
    connection.execute(
        "CREATE INDEX IF NOT EXISTS idx_learning_status ON learning_articles (status)"
    )
    connection.execute(
        "CREATE INDEX IF NOT EXISTS idx_learning_type ON learning_articles (article_type)"
    )
    connection.execute(
        "CREATE INDEX IF NOT EXISTS idx_learning_topic_order ON learning_topics (display_order, name)"
    )
    connection.execute(
        "CREATE INDEX IF NOT EXISTS idx_learning_article_topics_topic ON learning_article_topics (topic_id, article_id)"
    )
    connection.commit()
    connection.close()


def unique_article_slug(connection, title, article_id=None):
    base_slug = create_slug(title) or "article"
    slug = base_slug
    number = 2
    while True:
        if article_id is None:
            existing = connection.execute(
                "SELECT id FROM learning_articles WHERE slug = ?", (slug,)
            ).fetchone()
        else:
            existing = connection.execute(
                "SELECT id FROM learning_articles WHERE slug = ? AND id != ?",
                (slug, article_id),
            ).fetchone()
        if existing is None:
            return slug
        slug = f"{base_slug}-{number}"
        number += 1


def unique_topic_slug(connection, name, topic_id=None):
    base_slug = create_slug(name) or "topic"
    slug = base_slug
    number = 2
    while True:
        if topic_id is None:
            existing = connection.execute(
                "SELECT id FROM learning_topics WHERE slug = ?", (slug,)
            ).fetchone()
        else:
            existing = connection.execute(
                "SELECT id FROM learning_topics WHERE slug = ? AND id != ?",
                (slug, topic_id),
            ).fetchone()
        if existing is None:
            return slug
        slug = f"{base_slug}-{number}"
        number += 1


def normalize_topic_order(connection):
    topics = connection.execute(
        "SELECT id FROM learning_topics ORDER BY display_order, name, id"
    ).fetchall()
    for position, topic in enumerate(topics, start=1):
        connection.execute(
            "UPDATE learning_topics SET display_order = ? WHERE id = ?",
            (position * 10, topic["id"]),
        )


def format_learning_article_body(body):
    if not body:
        return ""

    escaped_body = html.escape(
        body,
        quote=False,
    )

    escaped_body = re.sub(
        r"\[\*\*(.+?)\*\*\]\((https?://[^\s)]+|/[^\s)]*)\)",
        r'<a href="\2"><strong>\1</strong></a>',
        escaped_body,
    )

    escaped_body = re.sub(
        r"\[(.+?)\]\((https?://[^\s)]+|/[^\s)]*)\)",
        r'<a href="\2">\1</a>',
        escaped_body,
    )

    escaped_body = re.sub(
        r"\*\*(.+?)\*\*",
        r"<strong>\1</strong>",
        escaped_body,
    )

    paragraphs = [
        paragraph.strip()
        for paragraph in re.split(
            r"\n\s*\n",
            escaped_body,
        )
        if paragraph.strip()
    ]

    formatted_paragraphs = []

    for paragraph in paragraphs:
        paragraph = paragraph.replace(
            "\n",
            "<br>",
        )

        formatted_paragraphs.append(
            f"<p>{paragraph}</p>"
        )

    return "".join(
        formatted_paragraphs
    )



def learning_body_html(article):
    if article["body_format"] == "html":
        return sanitize_article_html(article["body"])
    return sanitize_article_html(format_learning_article_body(article["body"]))


def learning_image_src(value):
    if value and value.lower().startswith(("https://", "http://")) and safe_link(value):
        return value
    return url_for("static", filename=value)


app.jinja_env.globals.update(
    learning_image_src=learning_image_src,
    learning_body_html=learning_body_html,
    article_display_status=article_display_status,
    eastern_input=eastern_input,
    eastern_display=eastern_display,
    announcement_status=announcement_status,
)


def learning_form_data():
    fields = (
        "title", "summary", "body", "article_type", "search_intent",
        "status", "featured_image_url", "featured_image_alt_text",
        "seo_title", "seo_description", "focus_keyword", "canonical_url",
        "social_image_url",
    )
    data = {key: request.form.get(key, "").strip() for key in fields}
    data["body_format"] = "html" if request.form.get("body_format") == "html" else "legacy"
    if data["body_format"] == "html":
        data["body"] = sanitize_article_html(data["body"])
    data["publication_time"] = request.form.get("publication_time", "").strip()
    data["is_featured"] = 1 if request.form.get("is_featured") else 0
    data["topic_ids"] = [
        int(value) for value in request.form.getlist("topic_ids")
        if value.isdigit()
    ]
    return data


def save_learning_article_image(uploaded_file):
    original_name = secure_filename(uploaded_file.filename or "")
    if not original_name or not allowed_image_file(original_name):
        return None
    extension = original_name.rsplit(".", 1)[1].lower()
    unique_name = (
        f"{datetime.now(UTC).strftime('%Y%m%d%H%M%S')}_"
        f"{secrets.token_hex(8)}.{extension}"
    )
    os.makedirs(LEARNING_UPLOAD_ROOT, exist_ok=True)
    uploaded_file.save(os.path.join(LEARNING_UPLOAD_ROOT, unique_name))
    return f"uploads/learning_center/{unique_name}"


def remove_learning_article_image(relative_path):
    if not relative_path or not relative_path.startswith("uploads/learning_center/"):
        return
    remove_public_website_upload(relative_path)


def apply_learning_image_upload(data, existing_image=None):
    uploaded_file = request.files.get("featured_image")
    remove_image = bool(request.form.get("remove_featured_image"))
    if remove_image:
        remove_learning_article_image(existing_image)
        data["featured_image_url"] = ""
        return data
    if uploaded_file and uploaded_file.filename:
        stored_path = save_learning_article_image(uploaded_file)
        if stored_path is None:
            raise ValueError("Use a JPG, JPEG, PNG, or WebP image.")
        remove_learning_article_image(existing_image)
        data["featured_image_url"] = stored_path
    elif not data["featured_image_url"] and existing_image:
        data["featured_image_url"] = existing_image
    return data


def get_article_topic_ids(connection, article_id):
    return {
        row["topic_id"]
        for row in connection.execute(
            "SELECT topic_id FROM learning_article_topics WHERE article_id = ?",
            (article_id,),
        ).fetchall()
    }


def save_article_topics(connection, article_id, topic_ids):
    valid_ids = {
        row["id"]
        for row in connection.execute(
            "SELECT id FROM learning_topics WHERE is_active = 1 OR id IN (SELECT topic_id FROM learning_article_topics WHERE article_id = ?)",
            (article_id,),
        ).fetchall()
    }
    selected_ids = set(topic_ids) & valid_ids
    connection.execute(
        "DELETE FROM learning_article_topics WHERE article_id = ?", (article_id,)
    )
    now = current_timestamp()
    for topic_id in selected_ids:
        connection.execute(
            "INSERT INTO learning_article_topics (article_id, topic_id, created_at) VALUES (?, ?, ?)",
            (article_id, topic_id, now),
        )


@app.route("/admin/website/learning-center")
@admin_required
def admin_learning_center():
    q = request.args.get("q", "").strip()
    status = request.args.get("status", "").strip()
    article_type = request.args.get("article_type", "").strip()
    topic_id = request.args.get("topic_id", "").strip()

    try:
        page = max(int(request.args.get("page", 1)), 1)
    except (TypeError, ValueError):
        page = 1

    per_page = 10

    connection = get_db_connection()

    counts = {
        "total": connection.execute(
            "SELECT COUNT(*) AS total FROM learning_articles"
        ).fetchone()["total"],
        "published": connection.execute(
            f"SELECT COUNT(*) AS total FROM learning_articles WHERE {public_article_sql()}"
        ).fetchone()["total"],
        "scheduled": connection.execute(
            f"SELECT COUNT(*) AS total FROM learning_articles WHERE {scheduled_article_sql()}"
        ).fetchone()["total"],
        "draft": connection.execute(
            "SELECT COUNT(*) AS total FROM learning_articles WHERE status = 'draft'"
        ).fetchone()["total"],
        "featured": connection.execute(
            "SELECT COUNT(*) AS total FROM learning_articles WHERE is_featured = 1"
        ).fetchone()["total"],
    }

    filters = []
    params = []

    if q:
        filters.append(
            "(a.title LIKE ? OR a.summary LIKE ? OR a.focus_keyword LIKE ? "
            "OR EXISTS ("
            "SELECT 1 "
            "FROM learning_article_topics latq "
            "JOIN learning_topics tq ON tq.id = latq.topic_id "
            "WHERE latq.article_id = a.id AND tq.name LIKE ?"
            "))"
        )
        params.extend([f"%{q}%"] * 4)

    if status == "published":
        filters.append(public_article_sql("a"))
    elif status == "scheduled":
        filters.append(scheduled_article_sql("a"))
    elif status == "draft":
        filters.append("a.status = 'draft'")

    if article_type in LEARNING_ARTICLE_TYPES:
        filters.append("a.article_type = ?")
        params.append(article_type)

    if topic_id.isdigit():
        filters.append(
            "EXISTS ("
            "SELECT 1 "
            "FROM learning_article_topics latf "
            "WHERE latf.article_id = a.id AND latf.topic_id = ?"
            ")"
        )
        params.append(int(topic_id))

    where_clause = (
        "WHERE " + " AND ".join(filters)
        if filters
        else ""
    )

    total_matching = connection.execute(
        f"""
        SELECT COUNT(*) AS total
        FROM learning_articles a
        {where_clause}
        """,
        params,
    ).fetchone()["total"]

    total_pages = max(
        (total_matching + per_page - 1) // per_page,
        1,
    )

    if page > total_pages:
        page = total_pages

    offset = (page - 1) * per_page

    articles = connection.execute(
        f"""
        SELECT a.*,
               GROUP_CONCAT(t.name, '||') AS topic_names
        FROM learning_articles a
        LEFT JOIN learning_article_topics lat
            ON lat.article_id = a.id
        LEFT JOIN learning_topics t
            ON t.id = lat.topic_id
        {where_clause}
        GROUP BY a.id
        ORDER BY
            a.is_featured DESC,
            a.updated_at DESC,
            a.title ASC
        LIMIT ? OFFSET ?
        """,
        params + [per_page, offset],
    ).fetchall()

    topics = connection.execute(
        """
        SELECT t.*, COUNT(lat.article_id) AS article_count
        FROM learning_topics t
        LEFT JOIN learning_article_topics lat
            ON lat.topic_id = t.id
        GROUP BY t.id
        ORDER BY t.display_order, t.name
        """
    ).fetchall()

    connection.close()

    return render_template(
        "admin_learning_center.html",
        articles=articles,
        topics=topics,
        counts=counts,
        q=q,
        status_filter=status,
        type_filter=article_type,
        topic_filter=topic_id,
        article_types=LEARNING_ARTICLE_TYPES,
        page=page,
        per_page=per_page,
        total_matching=total_matching,
        total_pages=total_pages,
    )

@app.route("/admin/website/learning-center/new", methods=["GET", "POST"])
@admin_required
def admin_learning_article_new():
    connection = get_db_connection()
    topics = connection.execute(
        "SELECT * FROM learning_topics WHERE is_active = 1 ORDER BY display_order, name"
    ).fetchall()
    if request.method == "POST":
        validate_csrf_token()
        data = learning_form_data()
        if not data["title"]:
            connection.close()
            flash("Article title is required.", "error")
            return render_template("admin_learning_article_form.html", article=None, form_data=data, topics=topics, selected_topic_ids=set(data["topic_ids"]), article_types=LEARNING_ARTICLE_TYPES, search_intents=LEARNING_SEARCH_INTENTS, page_heading="Add Article")
        try:
            status_value, published_at, publish_at_utc = article_publication(
                data["status"], data["publication_time"]
            )
            data = apply_learning_image_upload(data)
        except ValueError as error:
            connection.close()
            flash(str(error), "error")
            return render_template("admin_learning_article_form.html", article=None, form_data=data, topics=topics, selected_topic_ids=set(data["topic_ids"]), article_types=LEARNING_ARTICLE_TYPES, search_intents=LEARNING_SEARCH_INTENTS, page_heading="Add Article")
        slug = unique_article_slug(connection, data["title"])
        now = current_timestamp()
        cursor = connection.execute(
            """
            INSERT INTO learning_articles (
                title, slug, summary, body, article_type, category_id,
                search_intent, status, is_featured, featured_image_url,
                featured_image_alt_text, seo_title, seo_description,
                focus_keyword, canonical_url, social_image_url,
                published_at, created_at, updated_at, publish_at_utc, body_format
            ) VALUES (?, ?, ?, ?, ?, NULL, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (data["title"], slug, data["summary"], data["body"], data["article_type"] if data["article_type"] in LEARNING_ARTICLE_TYPES else "Roofing Education", data["search_intent"] if data["search_intent"] in LEARNING_SEARCH_INTENTS else "Informational", status_value, data["is_featured"], data["featured_image_url"], data["featured_image_alt_text"], data["seo_title"], data["seo_description"], data["focus_keyword"], data["canonical_url"], data["social_image_url"], published_at, now, now, publish_at_utc, data["body_format"]),
        )
        article_id = cursor.lastrowid
        save_article_topics(connection, article_id, data["topic_ids"])
        connection.commit(); connection.close()
        flash("The Learning Center article was created.", "success")
        return redirect(url_for("admin_learning_article_edit", article_id=article_id))
    connection.close()
    return render_template("admin_learning_article_form.html", article=None, form_data=None, topics=topics, selected_topic_ids=set(), article_types=LEARNING_ARTICLE_TYPES, search_intents=LEARNING_SEARCH_INTENTS, page_heading="Add Article")


@app.route("/admin/website/learning-center/<int:article_id>/edit", methods=["GET", "POST"])
@admin_required
def admin_learning_article_edit(article_id):
    connection = get_db_connection()
    article = connection.execute("SELECT * FROM learning_articles WHERE id = ?", (article_id,)).fetchone()
    if article is None:
        connection.close(); abort(404)
    selected_topic_ids = get_article_topic_ids(connection, article_id)
    topics = connection.execute(
        """
        SELECT * FROM learning_topics
        WHERE is_active = 1 OR id IN (SELECT topic_id FROM learning_article_topics WHERE article_id = ?)
        ORDER BY display_order, name
        """, (article_id,)
    ).fetchall()
    if request.method == "POST":
        validate_csrf_token(); data = learning_form_data()
        selected_topic_ids = set(data["topic_ids"])
        if not data["title"]:
            connection.close(); flash("Article title is required.", "error")
            return render_template("admin_learning_article_form.html", article=article, form_data=data, topics=topics, selected_topic_ids=selected_topic_ids, article_types=LEARNING_ARTICLE_TYPES, search_intents=LEARNING_SEARCH_INTENTS, page_heading="Edit Article")
        try:
            status_value, published_at, publish_at_utc = article_publication(
                data["status"], data["publication_time"], article
            )
            data = apply_learning_image_upload(data, existing_image=article["featured_image_url"])
        except ValueError as error:
            connection.close(); flash(str(error), "error")
            return render_template("admin_learning_article_form.html", article=article, form_data=data, topics=topics, selected_topic_ids=selected_topic_ids, article_types=LEARNING_ARTICLE_TYPES, search_intents=LEARNING_SEARCH_INTENTS, page_heading="Edit Article")
        slug = unique_article_slug(connection, data["title"], article_id)
        now = current_timestamp()
        connection.execute(
            """
            UPDATE learning_articles SET title=?, slug=?, summary=?, body=?, article_type=?, category_id=NULL,
                search_intent=?, status=?, is_featured=?, featured_image_url=?, featured_image_alt_text=?,
                seo_title=?, seo_description=?, focus_keyword=?, canonical_url=?, social_image_url=?,
                published_at=?, updated_at=?, publish_at_utc=?, body_format=? WHERE id=?
            """,
            (data["title"], slug, data["summary"], data["body"], data["article_type"] if data["article_type"] in LEARNING_ARTICLE_TYPES else "Roofing Education", data["search_intent"] if data["search_intent"] in LEARNING_SEARCH_INTENTS else "Informational", status_value, data["is_featured"], data["featured_image_url"], data["featured_image_alt_text"], data["seo_title"], data["seo_description"], data["focus_keyword"], data["canonical_url"], data["social_image_url"], published_at, now, publish_at_utc, data["body_format"], article_id),
        )
        save_article_topics(connection, article_id, data["topic_ids"])
        connection.commit(); connection.close()
        flash("The Learning Center article was updated.", "success")
        return redirect(url_for("admin_learning_article_edit", article_id=article_id))
    connection.close()
    return render_template("admin_learning_article_form.html", article=article, form_data=None, topics=topics, selected_topic_ids=selected_topic_ids, article_types=LEARNING_ARTICLE_TYPES, search_intents=LEARNING_SEARCH_INTENTS, page_heading="Edit Article")


@app.route("/admin/website/learning-center/<int:article_id>/delete", methods=["POST"])
@admin_required
def admin_learning_article_delete(article_id):
    validate_csrf_token(); connection = get_db_connection()
    article = connection.execute("SELECT id, featured_image_url FROM learning_articles WHERE id = ?", (article_id,)).fetchone()
    if article is None:
        connection.close(); abort(404)
    connection.execute("DELETE FROM learning_articles WHERE id = ?", (article_id,))
    connection.commit(); connection.close(); remove_learning_article_image(article["featured_image_url"])
    flash("The Learning Center article was deleted.", "success")
    return redirect(url_for("admin_learning_center"))


@app.route("/admin/website/learning-center/topics/new", methods=["POST"])
@roles_required("owner", "administrator")
def admin_learning_topic_new():
    validate_csrf_token()
    name = request.form.get("name", "").strip()
    seo_phrase = request.form.get("seo_phrase", "").strip()
    show_as_public_filter = 1 if request.form.get("show_as_public_filter") else 0
    if not name:
        flash("Topic name is required.", "error")
        return redirect(url_for("admin_learning_center") + "#topics")
    connection = get_db_connection()
    if connection.execute("SELECT id FROM learning_topics WHERE name = ? COLLATE NOCASE", (name,)).fetchone():
        connection.close(); flash("A topic with that name already exists.", "error")
        return redirect(url_for("admin_learning_center") + "#topics")
    slug = unique_topic_slug(connection, name)
    next_order = connection.execute("SELECT COALESCE(MAX(display_order), 0) + 10 AS next_order FROM learning_topics").fetchone()["next_order"]
    now = current_timestamp()
    connection.execute("INSERT INTO learning_topics (name, slug, seo_phrase, display_order, is_active, show_as_public_filter, created_at, updated_at) VALUES (?, ?, ?, ?, 1, ?, ?, ?)", (name, slug, seo_phrase, next_order, show_as_public_filter, now, now))
    connection.commit(); connection.close(); flash("Learning Center topic added.", "success")
    return redirect(url_for("admin_learning_center") + "#topics")


@app.route("/admin/website/learning-center/topics/<int:topic_id>/update", methods=["POST"])
@roles_required("owner", "administrator")
def admin_learning_topic_update(topic_id):
    validate_csrf_token()
    name = request.form.get("name", "").strip(); seo_phrase = request.form.get("seo_phrase", "").strip()
    is_active = 1 if request.form.get("is_active") else 0
    show_as_public_filter = 1 if request.form.get("show_as_public_filter") else 0
    if not name:
        flash("Topic name is required.", "error"); return redirect(url_for("admin_learning_center") + "#topics")
    connection = get_db_connection(); topic = connection.execute("SELECT * FROM learning_topics WHERE id = ?", (topic_id,)).fetchone()
    if topic is None:
        connection.close(); abort(404)
    if connection.execute("SELECT id FROM learning_topics WHERE name = ? COLLATE NOCASE AND id != ?", (name, topic_id)).fetchone():
        connection.close(); flash("A topic with that name already exists.", "error")
        return redirect(url_for("admin_learning_center") + "#topics")
    slug = unique_topic_slug(connection, name, topic_id)
    connection.execute("UPDATE learning_topics SET name=?, slug=?, seo_phrase=?, is_active=?, show_as_public_filter=?, updated_at=? WHERE id=?", (name, slug, seo_phrase, is_active, show_as_public_filter, current_timestamp(), topic_id))
    connection.commit(); connection.close(); flash("Topic updated.", "success")
    return redirect(url_for("admin_learning_center") + "#topics")


@app.route("/admin/website/learning-center/topics/<int:topic_id>/move/<direction>", methods=["POST"])
@roles_required("owner", "administrator")
def admin_learning_topic_move(topic_id, direction):
    validate_csrf_token()
    if direction not in {"up", "down"}: abort(404)
    connection = get_db_connection(); normalize_topic_order(connection)
    topics = connection.execute("SELECT id, display_order FROM learning_topics ORDER BY display_order, name, id").fetchall()
    ids = [topic["id"] for topic in topics]
    if topic_id not in ids:
        connection.close(); abort(404)
    current_index = ids.index(topic_id); target_index = current_index - 1 if direction == "up" else current_index + 1
    if 0 <= target_index < len(topics):
        current, target = topics[current_index], topics[target_index]
        connection.execute("UPDATE learning_topics SET display_order=? WHERE id=?", (target["display_order"], current["id"]))
        connection.execute("UPDATE learning_topics SET display_order=? WHERE id=?", (current["display_order"], target["id"]))
        connection.commit()
    connection.close(); return redirect(url_for("admin_learning_center") + "#topics")


@app.route("/admin/website/learning-center/topics/<int:topic_id>/delete", methods=["POST"])
@roles_required("owner", "administrator")
def admin_learning_topic_delete(topic_id):
    validate_csrf_token(); connection = get_db_connection()
    topic = connection.execute("SELECT * FROM learning_topics WHERE id = ?", (topic_id,)).fetchone()
    if topic is None:
        connection.close(); abort(404)
    article_count = connection.execute("SELECT COUNT(*) AS total FROM learning_article_topics WHERE topic_id = ?", (topic_id,)).fetchone()["total"]
    if article_count:
        connection.close(); flash("Remove this topic from its articles before deleting it.", "error")
        return redirect(url_for("admin_learning_center") + "#topics")
    connection.execute("DELETE FROM learning_topics WHERE id = ?", (topic_id,)); normalize_topic_order(connection)
    connection.commit(); connection.close(); flash("Topic deleted.", "success")
    return redirect(url_for("admin_learning_center") + "#topics")


@app.route("/admin/website/announcements")
@admin_required
def admin_homepage_announcements():
    connection = get_db_connection()
    announcements = connection.execute(
        "SELECT * FROM homepage_announcements ORDER BY id DESC"
    ).fetchall()
    connection.close()
    return render_template(
        "admin_homepage_announcements.html",
        announcements=announcements, themes=ANNOUNCEMENT_THEMES,
    )


@app.route("/admin/website/announcements/new", methods=["GET", "POST"])
@app.route("/admin/website/announcements/<int:announcement_id>/edit", methods=["GET", "POST"])
@admin_required
def admin_homepage_announcement_edit(announcement_id=None):
    connection = get_db_connection()
    announcement = None
    if announcement_id is not None:
        announcement = connection.execute(
            "SELECT * FROM homepage_announcements WHERE id = ?", (announcement_id,)
        ).fetchone()
        if announcement is None:
            connection.close()
            abort(404)

    if announcement is None:
        form = dict(title="", message="", theme="standard", link_text="", link_url="",
                    is_enabled=0, starts_at="", ends_at="")
    else:
        form = dict(announcement)
        form["starts_at"] = eastern_input(announcement["starts_at_utc"])
        form["ends_at"] = eastern_input(announcement["ends_at_utc"])

    if request.method == "POST":
        validate_csrf_token()
        form = {key: request.form.get(key, "").strip() for key in
                ("title", "message", "theme", "link_text", "link_url", "starts_at", "ends_at")}
        form["is_enabled"] = int(bool(request.form.get("is_enabled")))
        try:
            if not form["title"] or not form["message"]:
                raise ValueError("Enter a headline and a message.")
            if len(form["title"]) > 120 or len(form["message"]) > 1500:
                raise ValueError("Keep the headline within 120 characters and message within 1,500.")
            if form["theme"] not in ANNOUNCEMENT_THEMES:
                raise ValueError("Choose a valid border theme.")
            if bool(form["link_text"]) != bool(form["link_url"]):
                raise ValueError("Enter both link text and link URL, or leave both blank.")
            if form["link_url"] and not safe_link(form["link_url"]):
                raise ValueError("Use an HTTPS/HTTP link or a same-site path such as /contact.")
            if len(form["link_text"]) > 80 or len(form["link_url"]) > 2048:
                raise ValueError("The link text or URL is too long.")
            starts_at = eastern_input_to_utc(form["starts_at"], "Start time")
            ends_at = eastern_input_to_utc(form["ends_at"], "Expiration time")
            if starts_at and ends_at and ends_at <= starts_at:
                raise ValueError("Expiration must be later than the start time.")
            now = utc_now()
            values = (
                form["title"], form["message"], form["theme"], form["link_text"],
                form["link_url"], form["is_enabled"], starts_at, ends_at, now,
            )
            if announcement_id is None:
                cursor = connection.execute(
                    """
                    INSERT INTO homepage_announcements
                    (title, message, theme, link_text, link_url, is_enabled,
                     starts_at_utc, ends_at_utc, updated_at, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """, (*values, now)
                )
                announcement_id = cursor.lastrowid
            else:
                connection.execute(
                    """
                    UPDATE homepage_announcements SET title=?, message=?, theme=?,
                    link_text=?, link_url=?, is_enabled=?, starts_at_utc=?,
                    ends_at_utc=?, updated_at=? WHERE id=?
                    """, (*values, announcement_id)
                )
            connection.commit()
        except ValueError as error:
            flash(str(error), "error")
        else:
            connection.close()
            flash("Announcement saved.", "success")
            return redirect(url_for("admin_homepage_announcements"))

    connection.close()
    return render_template(
        "admin_homepage_announcement_form.html", announcement=announcement,
        form=form, themes=ANNOUNCEMENT_THEMES,
    )


@app.route("/admin/website/announcements/<int:announcement_id>/toggle", methods=["POST"])
@admin_required
def admin_homepage_announcement_toggle(announcement_id):
    validate_csrf_token()
    connection = get_db_connection()
    cursor = connection.execute(
        """UPDATE homepage_announcements
           SET is_enabled = 1 - is_enabled, updated_at = ? WHERE id = ?""",
        (utc_now(), announcement_id),
    )
    if not cursor.rowcount:
        connection.close()
        abort(404)
    connection.commit()
    connection.close()
    flash("Announcement updated. Its scheduled start and expiration are unchanged.", "success")
    return redirect(url_for("admin_homepage_announcements"))


@app.route("/admin/website/learning-center/<int:article_id>/preview")
@admin_required
def admin_learning_article_preview(article_id):
    connection = get_db_connection()
    article = connection.execute(
        "SELECT * FROM learning_articles WHERE id = ?", (article_id,)
    ).fetchone()
    if article is None:
        connection.close()
        abort(404)
    topics = connection.execute(
        """SELECT t.* FROM learning_topics t
           JOIN learning_article_topics lat ON lat.topic_id = t.id
           WHERE lat.article_id = ? ORDER BY t.display_order, t.name""",
        (article_id,),
    ).fetchall()
    connection.close()
    response = app.make_response(render_template(
        "learning_article.html", article=article,
        article_body_html=learning_body_html(article), topics=topics,
        related_articles=[], is_admin_preview=True,
    ))
    response.headers["Cache-Control"] = "private, no-store"
    response.headers["X-Robots-Tag"] = "noindex, nofollow"
    return response


ensure_database_schema()
ensure_learning_center_schema()

if __name__ == "__main__":
    app.run(debug=True)