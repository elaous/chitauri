from cryptography import x509

GOOGLE_REVOCATION_LIST_URL = "https://android.googleapis.com/attestation/status"

ATTESTATION_EXTENSION_OID = x509.ObjectIdentifier("1.3.6.1.4.1.11129.2.1.17")
PROVISIONING_INFO_EXTENSION_OID = x509.ObjectIdentifier("1.3.6.1.4.1.11129.2.1.30")
