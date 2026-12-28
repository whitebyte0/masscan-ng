/*
    ISAKMP / IKE replies on UDP ports 500 and 4500.

    The scanner's probe is one IKEv1 Main Mode SA request (templ-payloads.c).
    A gateway answers with the proposal it chose, with a Notify payload
    saying why it refuses (an IKEv2-only gateway answers
    NO-PROPOSAL-CHOSEN), or with an IKEv2 message. This module turns the
    reply into one line of text:

        IKEv1 Main Mode handshake SA=(Enc=3DES Hash=SHA1 Auth=PSK
            Group=2:modp1024 LifeType=Seconds LifeDuration=28800)
            VID=afcad71368a1f1c96b8696fc77570100(Dead Peer Detection v1.0)
        IKEv1 notify NO-PROPOSAL-CHOSEN
        IKEv2 IKE_SA_INIT notify INVALID_MAJOR_VERSION

    default_udp_parse() keeps the first 64 bytes as raw data instead: enough
    to see that something answered, not what it chose or which vendor IDs
    it sent.

    Names and numbers follow the IANA registries ("Internet Key Exchange
    (IKE) Attributes" for IKEv1, "Internet Key Exchange Version 2 (IKEv2)
    Parameters" for IKEv2); IKEv1 values use ike-scan's abbreviations.
    Vendor ID names follow ike-scan's ike-vendor-ids list, so the two tools
    describe a gateway the same way.
*/
#include "proto-isakmp.h"

#include "logger.h"
#include "masscan-app.h"
#include "massip-port.h"
#include "output.h"
#include "proto-banout.h"
#include "proto-preprocess.h"
#include "proto-udp.h"
#include "string_s.h"
#include "syn-cookie.h"
#include "util-cross.h"

/* A reply never chains more payloads; the limit stops a broken chain. */
#define ISAKMP_MAX_PAYLOADS 64
/* Bytes of a vendor ID or notify data printed before "..." */
#define ISAKMP_MAX_HEX 64

/* The 64-bit initiator cookie of a probe, from the scanner's 32-bit
 * sequence number: the number in the high half, and in the low half its
 * product with an odd constant, which is nonzero whenever the number is.
 * Neither half is ever zero, so the cookie is never the all-zero SPI that
 * IKEv2 forbids (RFC 7296 section 3.1), and never starts with the four zero
 * bytes of the NAT-T marker. Zero, which would make both, gets a fixed one. */
uint64_t isakmp_cookie64(uint64_t seqno) {
  uint32_t x = (uint32_t)seqno;
  if (x == 0)
    return 0x9E3779B97F4A7C15ULL;
  return ((uint64_t)x << 32) | (uint32_t)(x * 0x9E3779B1u);
}

/* The cookie in wire order. Where it goes in the datagram is all that
 * separates plain ISAKMP from NAT-T ISAKMP. */
static void cookie_bytes(unsigned char out[8], uint64_t seqno) {
  uint64_t v = isakmp_cookie64(seqno);
  unsigned i;
  for (i = 0; i < 8; i++)
    out[i] = (unsigned char)(v >> (8 * (7 - i)));
}

unsigned isakmp_set_cookie(unsigned char *px, size_t length, uint64_t seqno) {
  unsigned char cookie[8];

  cookie_bytes(cookie, seqno);
  if (length >= 8)
    memcpy(px, cookie, 8);
  return (unsigned)(isakmp_cookie64(seqno) >> 32);
}

unsigned isakmp_nat_set_cookie(unsigned char *px, size_t length,
                               uint64_t seqno) {
  unsigned char cookie[8];

  cookie_bytes(cookie, seqno);
  if (length >= 12)
    memcpy(px + 4, cookie, 8);
  return (unsigned)(isakmp_cookie64(seqno) >> 32);
}

struct Val2String {
  unsigned value;
  const char *string;
};

static const char *val2string(const struct Val2String *list, unsigned value) {
  size_t i;
  for (i = 0; list[i].string; i++) {
    if (list[i].value == value)
      return list[i].string;
  }
  return NULL;
}

/* Payloads that name themselves but are not decoded further: one probe
 * never gets them in full, and they carry no fingerprint. */
static const struct Val2String v1_payload_names[] = {
    {4, "KE"},   {5, "ID"},     {6, "Cert"},  {7, "CertReq"}, {8, "Hash"},
    {9, "Sig"},  {10, "Nonce"}, {12, "delete"},
    {0, NULL}};
static const struct Val2String v2_payload_names[] = {
    {35, "IDi"},    {36, "IDr"},    {37, "Cert"},   {38, "CertReq"},
    {39, "Auth"},   {40, "Nonce"},  {42, "delete"}, {44, "TSi"},
    {45, "TSr"},    {46, "encrypted"}, {47, "Config"}, {48, "EAP"},
    {0, NULL}};

static const struct Val2String v1_exchange_names[] = {
    /* IKEv1 exchange types, RFC 2408 section 3.1; Quick Mode and New Group Mode are RFC 2409's DOI-specific values */
    {1, "Base"}, {2, "Main Mode"}, {3, "Authentication Only"},
    {4, "Aggressive Mode"}, {32, "Quick Mode"}, {33, "New Group Mode"},
    {0, NULL}};

static const struct Val2String v1_class_names[] = {
    /* IKEv1 SA attribute classes, RFC 2409 Appendix A */
    {1, "Enc"}, {2, "Hash"}, {3, "Auth"},
    {4, "Group"}, {5, "GroupType"}, {6, "GroupPrime"},
    {7, "GroupGeneratorOne"}, {8, "GroupGeneratorTwo"}, {9, "GroupCurveA"},
    {10, "GroupCurveB"}, {11, "LifeType"}, {12, "LifeDuration"},
    {13, "PRF"}, {14, "KeyLength"}, {15, "FieldSize"},
    {16, "GroupOrder"},
    {0, NULL}};

static const struct Val2String v1_encryption_names[] = {
    /* IKEv1 encryption algorithms, IANA registry; ike-scan's abbreviations */
    {1, "DES"}, {2, "IDEA"}, {3, "Blowfish"},
    {4, "RC5"}, {5, "3DES"}, {6, "CAST"},
    {7, "AES"}, {8, "Camellia"},
    {0, NULL}};

static const struct Val2String v1_hash_names[] = {
    /* IKEv1 hash algorithms, IANA registry; ike-scan's abbreviations */
    {1, "MD5"}, {2, "SHA1"}, {3, "Tiger"},
    {4, "SHA2-256"}, {5, "SHA2-384"}, {6, "SHA2-512"},
    {0, NULL}};

static const struct Val2String v1_auth_names[] = {
    /* IKEv1 authentication methods, IANA registry; ike-scan's abbreviations */
    {1, "PSK"}, {2, "DSS"}, {3, "RSA_Sig"},
    {4, "RSA_Enc"}, {5, "RSA_RevEnc"}, {9, "ECDSA_SHA256"},
    {10, "ECDSA_SHA384"}, {11, "ECDSA_SHA512"},
    {0, NULL}};

static const struct Val2String group_names[] = {
    /* Diffie-Hellman groups as IKEv1 names them, IANA registry; ike-scan's abbreviations */
    {1, "modp768"}, {2, "modp1024"}, {5, "modp1536"},
    {14, "modp2048"}, {15, "modp3072"}, {16, "modp4096"},
    {17, "modp6144"}, {18, "modp8192"}, {19, "ecp256"},
    {20, "ecp384"}, {21, "ecp521"}, {22, "modp1024s160"},
    {23, "modp2048s224"}, {24, "modp2048s256"}, {25, "ecp192"},
    {26, "ecp224"}, {27, "brainpoolp224r1"}, {28, "brainpoolp256r1"},
    {29, "brainpoolp384r1"}, {30, "brainpoolp512r1"}, {31, "Curve25519"},
    {0, NULL}};

static const struct Val2String v1_group_type_names[] = {
    /* IKEv1 group types, RFC 2409 Appendix A */
    {1, "MODP"}, {2, "ECP"}, {3, "EC2N"},
    {0, NULL}};

static const struct Val2String v1_life_type_names[] = {
    /* IKEv1 life types, RFC 2409 Appendix A */
    {1, "Seconds"}, {2, "Kilobytes"},
    {0, NULL}};

static const struct Val2String v1_notify_names[] = {
    /* IKEv1 notify message types, RFC 2408 section 3.14.1 */
    {1, "INVALID-PAYLOAD-TYPE"}, {2, "DOI-NOT-SUPPORTED"}, {3, "SITUATION-NOT-SUPPORTED"},
    {4, "INVALID-COOKIE"}, {5, "INVALID-MAJOR-VERSION"}, {6, "INVALID-MINOR-VERSION"},
    {7, "INVALID-EXCHANGE-TYPE"}, {8, "INVALID-FLAGS"}, {9, "INVALID-MESSAGE-ID"},
    {10, "INVALID-PROTOCOL-ID"}, {11, "INVALID-SPI"}, {12, "INVALID-TRANSFORM-ID"},
    {13, "ATTRIBUTES-NOT-SUPPORTED"}, {14, "NO-PROPOSAL-CHOSEN"}, {15, "BAD-PROPOSAL-SYNTAX"},
    {16, "PAYLOAD-MALFORMED"}, {17, "INVALID-KEY-INFORMATION"}, {18, "INVALID-ID-INFORMATION"},
    {19, "INVALID-CERT-ENCODING"}, {20, "INVALID-CERTIFICATE"}, {21, "CERT-TYPE-UNSUPPORTED"},
    {22, "INVALID-CERT-AUTHORITY"}, {23, "INVALID-HASH-INFORMATION"}, {24, "AUTHENTICATION-FAILED"},
    {25, "INVALID-SIGNATURE"}, {26, "ADDRESS-NOTIFICATION"}, {27, "NOTIFY-SA-LIFETIME"},
    {28, "CERTIFICATE-UNAVAILABLE"}, {29, "UNSUPPORTED-EXCHANGE-TYPE"}, {30, "UNEQUAL-PAYLOAD-LENGTHS"},
    {16384, "CONNECTED"},
    {0, NULL}};

static const struct Val2String v2_exchange_names[] = {
    /* IKEv2 exchange types, IANA registry */
    {34, "IKE_SA_INIT"}, {35, "IKE_AUTH"}, {36, "CREATE_CHILD_SA"},
    {37, "INFORMATIONAL"}, {38, "IKE_SESSION_RESUME"}, {39, "GSA_AUTH"},
    {40, "GSA_REGISTRATION"}, {41, "GSA_REKEY"}, {42, "GSA_INBAND_REKEY"},
    {43, "IKE_INTERMEDIATE"}, {44, "IKE_FOLLOWUP_KE"},
    {0, NULL}};

static const struct Val2String v2_encryption_names[] = {
    /* IKEv2 encryption algorithms, IANA names without the ENCR_ prefix */
    {1, "DES-IV64"}, {2, "DES"}, {3, "3DES"},
    {4, "RC5"}, {5, "IDEA"}, {6, "CAST"},
    {7, "BLOWFISH"}, {8, "3IDEA"}, {9, "DES-IV32"},
    {11, "NULL"}, {12, "AES-CBC"}, {13, "AES-CTR"},
    {14, "AES-CCM-8"}, {15, "AES-CCM-12"}, {16, "AES-CCM-16"},
    {18, "AES-GCM-8"}, {19, "AES-GCM-12"}, {20, "AES-GCM-16"},
    {21, "NULL-AUTH-AES-GMAC"}, {23, "CAMELLIA-CBC"}, {24, "CAMELLIA-CTR"},
    {25, "CAMELLIA-CCM-8"}, {26, "CAMELLIA-CCM-12"}, {27, "CAMELLIA-CCM-16"},
    {28, "CHACHA20-POLY1305"}, {29, "AES-CCM-8-IIV"}, {30, "AES-GCM-16-IIV"},
    {31, "CHACHA20-POLY1305-IIV"}, {32, "KUZNYECHIK-MGM-KTREE"}, {33, "MAGMA-MGM-KTREE"},
    {34, "KUZNYECHIK-MGM-MAC-KTREE"}, {35, "MAGMA-MGM-MAC-KTREE"},
    {0, NULL}};

static const struct Val2String v2_prf_names[] = {
    /* IKEv2 pseudorandom functions, IANA names without the PRF_ prefix */
    {1, "HMAC-MD5"}, {2, "HMAC-SHA1"}, {3, "HMAC-TIGER"},
    {4, "AES128-XCBC"}, {5, "HMAC-SHA2-256"}, {6, "HMAC-SHA2-384"},
    {7, "HMAC-SHA2-512"}, {8, "AES128-CMAC"}, {9, "HMAC-STREEBOG-512"},
    {0, NULL}};

static const struct Val2String v2_integrity_names[] = {
    /* IKEv2 integrity algorithms, IANA names without the AUTH_ prefix */
    {0, ""}, {1, "HMAC-MD5-96"}, {2, "HMAC-SHA1-96"},
    {3, "DES-MAC"}, {4, "KPDK-MD5"}, {5, "AES-XCBC-96"},
    {6, "HMAC-MD5-128"}, {7, "HMAC-SHA1-160"}, {8, "AES-CMAC-96"},
    {9, "AES-128-GMAC"}, {10, "AES-192-GMAC"}, {11, "AES-256-GMAC"},
    {12, "HMAC-SHA2-256-128"}, {13, "HMAC-SHA2-384-192"}, {14, "HMAC-SHA2-512-256"},
    {0, NULL}};

static const struct Val2String v2_dh_names[] = {
    /* IKEv2 Diffie-Hellman groups, IANA registry; the same abbreviations as group_names */
    {0, "NONE"}, {1, "modp768"}, {2, "modp1024"},
    {5, "modp1536"}, {14, "modp2048"}, {15, "modp3072"},
    {16, "modp4096"}, {17, "modp6144"}, {18, "modp8192"},
    {19, "ecp256"}, {20, "ecp384"}, {21, "ecp521"},
    {22, "modp1024s160"}, {23, "modp2048s224"}, {24, "modp2048s256"},
    {25, "ecp192"}, {26, "ecp224"}, {27, "brainpoolp224r1"},
    {28, "brainpoolp256r1"}, {29, "brainpoolp384r1"}, {30, "brainpoolp512r1"},
    {31, "Curve25519"}, {32, "Curve448"}, {33, "GOST3410-2012-256"},
    {34, "GOST3410-2012-512"}, {35, "ml-kem-512"}, {36, "ml-kem-768"},
    {37, "ml-kem-1024"},
    {0, NULL}};

static const struct Val2String v2_notify_error_names[] = {
    /* IKEv2 notify message types that are errors, RFC 7296 section 3.10.1 and later */
    {1, "UNSUPPORTED_CRITICAL_PAYLOAD"}, {4, "INVALID_IKE_SPI"}, {5, "INVALID_MAJOR_VERSION"},
    {7, "INVALID_SYNTAX"}, {9, "INVALID_MESSAGE_ID"}, {11, "INVALID_SPI"},
    {14, "NO_PROPOSAL_CHOSEN"}, {17, "INVALID_KE_PAYLOAD"}, {24, "AUTHENTICATION_FAILED"},
    {34, "SINGLE_PAIR_REQUIRED"}, {35, "NO_ADDITIONAL_SAS"}, {36, "INTERNAL_ADDRESS_FAILURE"},
    {37, "FAILED_CP_REQUIRED"}, {38, "TS_UNACCEPTABLE"}, {39, "INVALID_SELECTORS"},
    {40, "UNACCEPTABLE_ADDRESSES"}, {41, "UNEXPECTED_NAT_DETECTED"}, {42, "USE_ASSIGNED_HoA"},
    {43, "TEMPORARY_FAILURE"}, {44, "CHILD_SA_NOT_FOUND"}, {45, "INVALID_GROUP_ID"},
    {46, "AUTHORIZATION_FAILED"}, {47, "STATE_NOT_FOUND"}, {48, "TS_MAX_QUEUE"},
    {49, "REGISTRATION_FAILED"},
    {0, NULL}};

static const struct Val2String v2_notify_status_names[] = {
    /* IKEv2 notify message types that are statuses, RFC 7296 section 3.10.1 and later */
    {16384, "INITIAL_CONTACT"}, {16385, "SET_WINDOW_SIZE"},
    {16386, "ADDITIONAL_TS_POSSIBLE"}, {16387, "IPCOMP_SUPPORTED"},
    {16388, "NAT_DETECTION_SOURCE_IP"}, {16389, "NAT_DETECTION_DESTINATION_IP"},
    {16390, "COOKIE"}, {16391, "USE_TRANSPORT_MODE"},
    {16392, "HTTP_CERT_LOOKUP_SUPPORTED"}, {16393, "REKEY_SA"},
    {16394, "ESP_TFC_PADDING_NOT_SUPPORTED"}, {16395, "NON_FIRST_FRAGMENTS_ALSO"},
    {16396, "MOBIKE_SUPPORTED"}, {16397, "ADDITIONAL_IP4_ADDRESS"},
    {16398, "ADDITIONAL_IP6_ADDRESS"}, {16399, "NO_ADDITIONAL_ADDRESSES"},
    {16400, "UPDATE_SA_ADDRESSES"}, {16401, "COOKIE2"},
    {16402, "NO_NATS_ALLOWED"}, {16403, "AUTH_LIFETIME"},
    {16404, "MULTIPLE_AUTH_SUPPORTED"}, {16405, "ANOTHER_AUTH_FOLLOWS"},
    {16406, "REDIRECT_SUPPORTED"}, {16407, "REDIRECT"},
    {16408, "REDIRECTED_FROM"}, {16409, "TICKET_LT_OPAQUE"},
    {16410, "TICKET_REQUEST"}, {16411, "TICKET_ACK"},
    {16412, "TICKET_NACK"}, {16413, "TICKET_OPAQUE"},
    {16414, "LINK_ID"}, {16415, "USE_WESP_MODE"},
    {16416, "ROHC_SUPPORTED"}, {16417, "EAP_ONLY_AUTHENTICATION"},
    {16418, "CHILDLESS_IKEV2_SUPPORTED"}, {16419, "QUICK_CRASH_DETECTION"},
    {16420, "IKEV2_MESSAGE_ID_SYNC_SUPPORTED"}, {16421, "IPSEC_REPLAY_COUNTER_SYNC_SUPPORTED"},
    {16422, "IKEV2_MESSAGE_ID_SYNC"}, {16423, "IPSEC_REPLAY_COUNTER_SYNC"},
    {16424, "SECURE_PASSWORD_METHODS"}, {16425, "PSK_PERSIST"},
    {16426, "PSK_CONFIRM"}, {16427, "ERX_SUPPORTED"},
    {16428, "IFOM_CAPABILITY"}, {16429, "GROUP_SENDER"},
    {16430, "IKEV2_FRAGMENTATION_SUPPORTED"}, {16431, "SIGNATURE_HASH_ALGORITHMS"},
    {16432, "CLONE_IKE_SA_SUPPORTED"}, {16433, "CLONE_IKE_SA"},
    {16434, "PUZZLE"}, {16435, "USE_PPK"},
    {16436, "PPK_IDENTITY"}, {16437, "NO_PPK_AUTH"},
    {16438, "INTERMEDIATE_EXCHANGE_SUPPORTED"}, {16439, "IP4_ALLOWED"},
    {16440, "IP6_ALLOWED"}, {16441, "ADDITIONAL_KEY_EXCHANGE"},
    {16442, "USE_AGGFRAG"}, {16443, "SUPPORTED_AUTH_METHODS"},
    {16444, "SA_RESOURCE_INFO"}, {16445, "USE_PPK_INT"},
    {16446, "PPK_IDENTITY_KEY"}, {16447, "IKE_SA_INIT_FULL_TRANSCRIPT_AUTH"},
    {16448, "CHILD_SA_PFS_INFO_SUPPORTED"}, {16449, "OPTIMIZED_REKEY_SUPPORTED"},
    {16450, "OPTIMIZED_REKEY"},
    {0, NULL}};
/* Well-known vendor IDs as hex prefixes; an entry that starts a
 * longer one is listed after it. */
struct VendorId {
  const char *hex;
  const char *name;
};

static const struct VendorId vendor_ids[] = {
    {"afcad71368a1f1c96b8696fc77570100", "Dead Peer Detection v1.0"},
    {"afcad71368a1f1c96b8696fc7757", "Dead Peer Detection"},
    {"09002689dfd6b712", "XAUTH"},
    {"4048b7d56ebce88525e7de7f00d6c2d3", "IKE Fragmentation"},
    {"12f5f28c457168a9702d9fe274cc0100", "Cisco Unity"},
    {"4a131c81070358455c5728f20e95452f", "RFC 3947 NAT-T"},
    {"fb1de3cdf341b7ea16b7e5be0855f120", "MS-Negotiation Discovery Capable"},
    {"e3a5966a76379fe707228231e5ce8652", "IKE CGA version 1"},
    {"8db7a41811221660", "draft-ietf-ipsec-heartbeats-00"},
    {"4485152d18b6bbcd0be8a8469579ddcc", "draft-ietf-ipsec-nat-t-ike-00"},
    {"16f6ca16e4a4066d83821a0f0aeaa862", "draft-ietf-ipsec-nat-t-ike-01"},
    {"90cb80913ebb696e086381b5ec427b1f", "draft-ietf-ipsec-nat-t-ike-02"},
    {"cd60464335df21f87cfdb2fc68b6a448", "draft-ietf-ipsec-nat-t-ike-02"},
    {"7d9419a65310ca6f2c179d9215529d56", "draft-ietf-ipsec-nat-t-ike-03"},
    {"9909b64eed937c6573de52ace952fa6b", "draft-ietf-ipsec-nat-t-ike-04"},
    {"80d0bb3def54565ee84645d4c85ce3ee", "draft-ietf-ipsec-nat-t-ike-05"},
    {"4d1e0e136deafa34c4f3ea9f02ec7285", "draft-ietf-ipsec-nat-t-ike-06"},
    {"439b59f8ba676c4c7737ae22eab8f582", "draft-ietf-ipsec-nat-t-ike-07"},
    {"8f8d83826d246b6fc7a8a6a428c11de8", "draft-ietf-ipsec-nat-t-ike-08"},
    {"42ea5b6f898d9773a575df26e7dd19e1", "draft-ietf-ipsec-nat-t-ike-09"},
    {"882fe56d6fd20dbc2251613b2ebe5beb", "strongSwan"},
    {"7003cbc1097dbe9c2600ba6983bc8b35", "KAME/racoon"},
    {"4865617274426561745f4e6f74696679", "HeartBeat_Notify"},
    {"486561727442656174204e6f74696679", "HeartBeat Notify"},
    {"404bf439522ca3f6", "SonicWall-a"},
    {"da8e937880010000", "SonicWall-b"},
    {"f6f7efc7f5aeb8cb158cb9d094ba69e7", "VPN-3000-client"},
    {"1f07f70eaa6514d3b0fa96542a50", "Cisco VPN Concentrator"},
    {"47bbe7c993f1fc13b4e6d0db565c68e5", "SafeNet SoftRemote"},
    {"424e4553", "Nortel Contivity"},
    {"f4ed19e0c114eb516faaac0ee37daf28", "Firewall-1"},
    {"27bab5dc01ea0760ea4e3190ac27c0d0", "draft-stenberg-ipsec-nat-traversal-01"},
    {"6105c422e76847e43f9684801292aecd", "draft-stenberg-ipsec-nat-traversal-02"},
    {NULL, NULL}};

static const struct Val2String windows_versions[] = {
    /* the version suffix of the Windows vendor ID, big-endian */
    {2, "Windows-2000"}, {3, "Windows-XP-SP1"}, {4, "Windows-2003-or-XP-SP2"},
    {5, "Windows-Vista"}, {6, "Windows-2008"}, {7, "Windows-7"},
    {8, "Windows-2008-R2"}, {9, "Windows-8"}, {10, "Windows-2012"},
    {0, NULL}};

static unsigned be16(const unsigned char *px) {
  return (unsigned)px[0] << 8 | px[1];
}

static unsigned long be32(const unsigned char *px) {
  return (unsigned long)px[0] << 24 | (unsigned long)px[1] << 16 |
         (unsigned long)px[2] << 8 | px[3];
}

static void put(struct BannerOutput *banout, const char *text) {
  banout_append(banout, PROTO_ISAKMP, text, AUTO_LEN);
}

static void put_number(struct BannerOutput *banout, unsigned long long number) {
  char buf[24];

  sprintf_s(buf, sizeof(buf), "%llu", number);
  put(banout, buf);
}

/* A value's name, or its number when it has none. */
static void put_named(struct BannerOutput *banout,
                      const struct Val2String *names, unsigned value) {
  const char *name = val2string(names, value);

  if (name != NULL)
    put(banout, name);
  else
    put_number(banout, value);
}

static void put_hex(struct BannerOutput *banout, const unsigned char *px,
                    size_t length) {
  size_t i;

  for (i = 0; i < length && i < ISAKMP_MAX_HEX; i++)
    banout_append_hexint(banout, PROTO_ISAKMP, px[i], 2);
  if (length > ISAKMP_MAX_HEX)
    put(banout, "...");
}

/* A big-endian value of up to 8 bytes as a decimal number, anything
 * longer as hex. */
static void put_value(struct BannerOutput *banout, const unsigned char *px,
                      size_t length) {
  unsigned long long number = 0;
  size_t i;

  if (length <= 8) {
    for (i = 0; i < length; i++)
      number = (number << 8) | px[i];
    put_number(banout, number);
  } else {
    put(banout, "0x");
    put_hex(banout, px, length);
  }
}

/* One data attribute in the TV/TLV encoding of RFC 2408 section 3.3, which
 * IKEv2 reuses (RFC 7296 section 3.3.5). Returns how many bytes it takes,
 * or 0 when it does not fit. */
static size_t attribute_decode(const unsigned char *px, size_t length,
                               unsigned *type, const unsigned char **value,
                               size_t *value_length) {
  size_t len;

  if (length < 4)
    return 0;
  *type = ((unsigned)(px[0] & 0x7F) << 8) | px[1];
  if (px[0] & 0x80) {
    /* TV: the value is the last two bytes */
    *value = px + 2;
    *value_length = 2;
    return 4;
  }
  /* TLV: the value follows and is as long as its length says. Nothing is
   * padded between attributes (RFC 2408 section 3.6). */
  len = be16(px + 2);
  if (len > length - 4)
    return 0;
  *value = px + 4;
  *value_length = len;
  return 4 + len;
}

static void v1_attributes(struct BannerOutput *banout,
                          const unsigned char *px, size_t length,
                          int *is_first) {
  while (length >= 4) {
    unsigned type;
    unsigned number;
    const unsigned char *value;
    size_t value_length, used;
    const char *name;
    char buf[32];

    used = attribute_decode(px, length, &type, &value, &value_length);
    if (used == 0)
      break;
    px += used;
    length -= used;
    if (type == 0) /* padding */
      continue;
    /* the values that have names fit in 16 bits */
    number = value_length >= 2 ? be16(value) : value_length == 1 ? value[0] : 0;

    if (!*is_first)
      put(banout, " ");
    *is_first = 0;
    name = val2string(v1_class_names, type);
    if (name != NULL) {
      put(banout, name);
    } else {
      sprintf_s(buf, sizeof(buf), "Attr%u", type);
      put(banout, buf);
    }
    put(banout, "=");
    switch (type) {
    case 1:
      put_named(banout, v1_encryption_names, number);
      break;
    case 2:
      put_named(banout, v1_hash_names, number);
      break;
    case 3:
      put_named(banout, v1_auth_names, number);
      break;
    case 4:
      put_number(banout, number);
      name = val2string(group_names, number);
      if (name != NULL) {
        put(banout, ":");
        put(banout, name);
      }
      break;
    case 5:
      put_named(banout, v1_group_type_names, number);
      break;
    case 11:
      put_named(banout, v1_life_type_names, number);
      break;
    default:
      put_value(banout, value, value_length);
      break;
    }
  }
}

/* The SA payload of an IKEv1 reply. Returns the Next Payload byte of its
 * last transform: RFC 2408 chains the payload that follows the SA there. */
static unsigned v1_sa(struct BannerOutput *banout, const unsigned char *px,
                      size_t length) {
  const unsigned char *proposal, *end, *transform, *transform_end;
  unsigned last_transform_next = 0;
  int is_first;

  if (length < 8)
    return 0;
  if (be32(px) != 1) { /* not the IPsec DOI: the attribute classes below are IPsec's */
    put(banout, " SA=(DOI=");
    put_number(banout, be32(px));
    put(banout, ")");
    return 0;
  }

  proposal = px + 8; /* past DOI and situation */
  end = px + length;
  while (proposal + 8 <= end) {
    size_t proposal_length = be16(proposal + 2);
    unsigned more = proposal[0];
    size_t spi_size = proposal[6];

    if (proposal_length < 8 || proposal_length > (size_t)(end - proposal) ||
        spi_size > proposal_length - 8)
      break;
    transform = proposal + 8 + spi_size;
    transform_end = proposal + proposal_length;

    put(banout, " SA=(");
    is_first = 1;
    while (transform + 8 <= transform_end) {
      size_t transform_length = be16(transform + 2);

      if (transform_length < 8 ||
          transform_length > (size_t)(transform_end - transform))
        break;
      last_transform_next = transform[0];
      v1_attributes(banout, transform + 8, transform_length - 8, &is_first);
      transform += transform_length;
    }
    put(banout, ")");

    proposal += proposal_length;
    if (more != 2) /* 2: another proposal follows */
      break;
  }
  return last_transform_next;
}

static const struct Val2String v2_esn_names[] = {
    /* Extended sequence numbers, RFC 7296 section 3.3.2 */
    {0, "no"},
    {1, "yes"},
    {0, NULL}};

/* IKEv2 transform types (RFC 7296 section 3.3.2): what the label is and
 * which table names its values. */
static const struct {
  unsigned type;
  const char *label;
  const struct Val2String *names;
} v2_transform_kinds[] = {{1, "Enc", v2_encryption_names},
                          {2, "PRF", v2_prf_names},
                          {3, "Integ", v2_integrity_names},
                          {4, "DH", v2_dh_names},
                          {5, "ESN", v2_esn_names}};

static void v2_transforms(struct BannerOutput *banout,
                          const unsigned char *px, size_t length,
                          int *is_first) {
  while (length >= 8) {
    size_t transform_length = be16(px + 2) & 0x7FFF;
    unsigned type = px[4], id = be16(px + 6), i;
    const unsigned char *attribute, *attribute_end;
    char buf[24];

    if (transform_length < 8 || transform_length > length)
      break;

    if (!*is_first)
      put(banout, " ");
    *is_first = 0;
    for (i = 0; i < sizeof(v2_transform_kinds) / sizeof(v2_transform_kinds[0]);
         i++) {
      if (v2_transform_kinds[i].type == type) {
        put(banout, v2_transform_kinds[i].label);
        put(banout, "=");
        put_named(banout, v2_transform_kinds[i].names, id);
        break;
      }
    }
    if (i == sizeof(v2_transform_kinds) / sizeof(v2_transform_kinds[0])) {
      sprintf_s(buf, sizeof(buf), "Type%u=%u", type, id);
      put(banout, buf);
    }

    attribute = px + 8;
    attribute_end = px + transform_length;
    while (attribute + 4 <= attribute_end) {
      unsigned attribute_type;
      const unsigned char *value;
      size_t value_length, used;

      used = attribute_decode(attribute, (size_t)(attribute_end - attribute),
                              &attribute_type, &value, &value_length);
      if (used == 0)
        break;
      attribute += used;
      if (attribute_type == 0)
        continue;
      if (!*is_first)
        put(banout, " ");
      *is_first = 0;
      if (attribute_type == 14) { /* Key Length, the one attribute IKEv2 defines */
        put(banout, "KeyLength");
      } else {
        sprintf_s(buf, sizeof(buf), "Attr%u", attribute_type);
        put(banout, buf);
      }
      put(banout, "=");
      put_value(banout, value, value_length);
    }

    px += transform_length;
    length -= transform_length;
  }
}

static void v2_sa(struct BannerOutput *banout, const unsigned char *px,
                  size_t length) {
  while (length >= 8) {
    size_t proposal_length = be16(px + 2) & 0x7FFF;
    unsigned more = px[0];
    size_t spi_size = px[6];
    int is_first;

    if (proposal_length < 8 || proposal_length > length ||
        spi_size > proposal_length - 8)
      break;
    put(banout, " SA=(");
    is_first = 1;
    v2_transforms(banout, px + 8 + spi_size, proposal_length - 8 - spi_size,
                  &is_first);
    put(banout, ")");
    px += proposal_length;
    length -= proposal_length;
    if (more == 0) /* 0: last proposal, 2 or 3: more follow */
      break;
  }
}

static void put_v1_notify(struct BannerOutput *banout,
                          const unsigned char *px, size_t length) {
  unsigned spi_size, type;

  if (length < 8)
    return;
  spi_size = px[5];
  if (spi_size > length - 8)
    return;
  /* RFC 2408 section 3.14: the message type follows the SPI size, and the
   * SPI (for ISAKMP the cookie pair, to be ignored) comes after it. */
  type = be16(px + 6);
  put(banout, " notify ");
  put_named(banout, v1_notify_names, type);
  if (length > 8 + spi_size) { /* notification data */
    put(banout, "(");
    put_hex(banout, px + 8 + spi_size, length - 8 - spi_size);
    put(banout, ")");
  }
}

static void put_v2_notify(struct BannerOutput *banout, struct IsakmpInfo *info,
                          const unsigned char *px, size_t length) {
  unsigned spi_size, type;
  const unsigned char *data;
  size_t data_length;

  if (length < 4)
    return;
  spi_size = px[1];
  if (spi_size > length - 4)
    return;
  /* RFC 7296 section 3.10: the message type follows the SPI size, and the
   * SPI comes after it. */
  type = be16(px + 2);
  data = px + 4 + spi_size;
  data_length = length - 4 - spi_size;
  put(banout, " notify ");
  put_named(banout, type < 16384 ? v2_notify_error_names
                                 : v2_notify_status_names,
            type);
  if (type == 17 && data_length >= 2) { /* INVALID_KE_PAYLOAD names the group it wants */
    info->ke_group = be16(data);
    put(banout, "(DH ");
    put_number(banout, be16(data));
    put(banout, ")");
  } else if (data_length > 0) {
    put(banout, "(");
    put_hex(banout, data, data_length);
    put(banout, ")");
  }
}

static const char *vendor_id_name(const unsigned char *px, size_t length) {
  static const char windows[] = "1e2b516905991c7d7c96fcbfb587e461";
  char hex[2 * ISAKMP_MAX_HEX + 1];
  size_t i;

  if (length == 0)
    return NULL;
  if (length > ISAKMP_MAX_HEX)
    length = ISAKMP_MAX_HEX;
  for (i = 0; i < length; i++) {
    hex[2 * i] = "0123456789abcdef"[px[i] >> 4];
    hex[2 * i + 1] = "0123456789abcdef"[px[i] & 0xF];
  }
  hex[2 * length] = '\0';

  if (length >= 20 && memcmp(hex, windows, strlen(windows)) == 0) {
    const char *name = val2string(windows_versions, be32(px + 16));
    return name != NULL ? name : "Windows";
  }

  for (i = 0; vendor_ids[i].name; i++) {
    size_t prefix = strlen(vendor_ids[i].hex);

    if (2 * length >= prefix && memcmp(hex, vendor_ids[i].hex, prefix) == 0)
      return vendor_ids[i].name;
  }
  return NULL;
}

static void put_vid(struct BannerOutput *banout, const unsigned char *px,
                    size_t length) {
  const char *name = vendor_id_name(px, length);
  int is_text = length > 0 && length <= ISAKMP_MAX_HEX;
  size_t i;

  for (i = 0; i < length && is_text; i++)
    if (px[i] < 0x20 || px[i] > 0x7E)
      is_text = 0;

  put(banout, " VID=");
  put_hex(banout, px, length);
  if (name != NULL) {
    put(banout, "(");
    put(banout, name);
    put(banout, ")");
  } else if (is_text) { /* some vendors send readable text, e.g. CISCO-DELETE-REASON */
    put(banout, "(");
    banout_append(banout, PROTO_ISAKMP, px, length);
    put(banout, ")");
  }
}

static void put_payload_name(struct BannerOutput *banout,
                             const struct Val2String *names, unsigned type) {
  const char *name = val2string(names, type);
  char buf[24];

  put(banout, " ");
  if (name != NULL) {
    put(banout, name);
  } else {
    sprintf_s(buf, sizeof(buf), "payload%u", type);
    put(banout, buf);
  }
}

/* A reply on port 4500 carries the 4-byte non-ESP marker in front, though
 * some gateways leave it out. Our own cookie never starts with four zero
 * bytes, so four zeroes mean the marker. */
static size_t natt_marker(const unsigned char *px, size_t length) {
  if (length >= 32 && px[0] == 0 && px[1] == 0 && px[2] == 0 && px[3] == 0)
    return 4;
  return 0;
}

/* Decodes one ISAKMP message, the UDP payload with or without the NAT-T
 * marker, into banout, and says what it is in info. Returns 0 when it is
 * ISAKMP, 1 when it is not: too short, an unknown version, or lengths that
 * do not add up. */
static int isakmp_parse(const unsigned char *px, size_t length,
                        struct BannerOutput *banout,
                        struct IsakmpInfo *info) {
  unsigned version, exchange, flags, next;
  size_t message_length, offset, i;
  int is_first_exchange;

  offset = natt_marker(px, length);
  px += offset;
  length -= offset;
  if (length < 28)
    return 1;
  version = px[17] >> 4;
  if (version != 1 && version != 2)
    return 1;
  info->version = version;
  info->is_notify = 0;
  info->ke_group = 0;
  message_length = be32(px + 24);
  if (message_length < 28 || message_length > length)
    return 1;
  length = message_length;
  exchange = px[18];
  flags = px[19];
  next = px[16];

  put(banout, version == 1 ? "IKEv1" : "IKEv2");
  if (version == 1) {
    const char *name = val2string(v1_exchange_names, exchange);
    char buf[24];

    /* An Informational message carries notifies, and the notify says what
     * the message is; the exchange type would add nothing. */
    if (exchange != 5) {
      put(banout, " ");
      if (name != NULL) {
        put(banout, name);
      } else {
        sprintf_s(buf, sizeof(buf), "exchange%u", exchange);
        put(banout, buf);
      }
    }
    is_first_exchange = (exchange == 2 || exchange == 4);
    if (flags & 0x01) { /* everything after the header is ciphertext */
      put(banout, " encrypted");
      return 0;
    }
  } else {
    const char *name = val2string(v2_exchange_names, exchange);
    char buf[24];

    put(banout, " ");
    if (name != NULL) {
      put(banout, name);
    } else {
      sprintf_s(buf, sizeof(buf), "exchange%u", exchange);
      put(banout, buf);
    }
    is_first_exchange = (exchange == 34);
    if (next == 46) { /* an Encrypted payload holds all the others */
      put(banout, " encrypted");
      return 0;
    }
  }

  offset = 28;
  for (i = 0; i < ISAKMP_MAX_PAYLOADS && next != 0; i++) {
    size_t payload_length;
    const unsigned char *payload;
    unsigned following;

    if (length - offset < 4)
      return 1;
    payload_length = be16(px + offset + 2);
    if (version == 2)
      payload_length &= 0x7FFF; /* the top bit is reserved */
    if (payload_length < 4 || payload_length > length - offset)
      return 1;
    payload = px + offset + 4;
    following = px[offset];

    if (version == 1 && next == 1) {
      /* Security Association. RFC 2408 chains the payload after the SA
       * from its last transform; many responders put it in the SA
       * payload's own header instead. The values 2 and 3 point inside the
       * SA, at proposals and transforms, so they cannot name the payload
       * that follows it. */
      unsigned inner;

      if (is_first_exchange)
        put(banout, " handshake");
      inner = v1_sa(banout, payload, payload_length - 4);
      next = (following != 2 && following != 3)
                 ? following
                 : (inner != 2 && inner != 3 ? inner : 0);
    } else if (version == 1 && next == 11) {
      info->is_notify = 1;
      put_v1_notify(banout, payload, payload_length - 4);
      next = following;
    } else if (next == (version == 1 ? 13 : 43)) { /* Vendor ID */
      put_vid(banout, payload, payload_length - 4);
      next = following;
    } else if (version == 2 && next == 33) {
      if (is_first_exchange)
        put(banout, " handshake");
      v2_sa(banout, payload, payload_length - 4);
      next = following;
    } else if (version == 2 && next == 34) { /* Key Exchange: only the group is named */
      if (payload_length >= 6) {
        put(banout, " KE=DH");
        put_number(banout, be16(payload));
      }
      next = following;
    } else if (version == 2 && next == 41) {
      put_v2_notify(banout, info, payload, payload_length - 4);
      next = following;
    } else {
      put_payload_name(banout, version == 1 ? v1_payload_names : v2_payload_names,
                       next);
      next = following;
    }
    offset += payload_length;
  }
  return 0;
}

/* What a reply asks to be sent next. An IKEv1 Notify means the gateway
 * refused that negotiation, and an IKEv2 request to the same port gets a
 * real answer from most such gateways. An IKEv2 INVALID_KE_PAYLOAD means
 * the request would do with the group it names: RFC 7296 section 1.2 has
 * the initiator send it again with that group. */
static struct IsakmpFollowup isakmp_followup_of(const struct IsakmpInfo *info,
                                                 int cookie_ok) {
  struct IsakmpFollowup followup = {0, 0};

  /* Only a reply that echoes our cookie asks for anything to be sent, so a
   * forged packet cannot make the scanner send anything. */
  if (!cookie_ok)
    return followup;
  if (info->version == 1 && info->is_notify)
    followup.request = 1;
  if (info->version == 2 && info->ke_group != 0) {
    followup.request = 1;
    followup.group = info->ke_group;
  }
  return followup;
}

unsigned isakmp_handle_response(struct Banner1 *banner1, struct Output *out,
                                time_t timestamp, const unsigned char *px,
                                size_t length,
                                struct PreprocessedInfo *parsed,
                                uint64_t entropy, struct IsakmpFollowup *followup) {
  ipaddress ip_them = parsed->src_ip;
  ipaddress ip_me = parsed->dst_ip;
  unsigned port_them = parsed->port_src;
  unsigned port_me = parsed->port_dst;
  struct BannerOutput banout[1];
  struct IsakmpInfo info;
  unsigned char expected[8];
  uint64_t seqno;
  int cookie_ok;

  if (followup != NULL) {
    followup->request = 0;
    followup->group = 0;
  }
  banout_init(banout);
  if (isakmp_parse(px, length, banout, &info) != 0) {
    banout_release(banout);
    return default_udp_parse(banner1, out, timestamp, px, length, parsed,
                             entropy);
  }

  /* The reply answers our probe only if it echoes the cookie the probe
   * sent. The probe's sequence number is recovered from the connection
   * tuple, as the other UDP parsers do. */
  seqno = syn_cookie(&ip_them, port_them | Templ_UDP, &ip_me, port_me,
                     entropy);
  cookie_bytes(expected, seqno);
  cookie_ok = memcmp(px + natt_marker(px, length), expected, 8) == 0;
  if (!cookie_ok)
    put(banout, " COOKIE-MISMATCH");

  if (followup != NULL)
    *followup = isakmp_followup_of(&info, cookie_ok);

  output_report_banner(out, timestamp, &ip_them, 17 /* udp */, port_them,
                       PROTO_ISAKMP, parsed->ip_ttl,
                       banout_string(banout, PROTO_ISAKMP),
                       banout_string_length(banout, PROTO_ISAKMP));

  banout_release(banout);
  return 0;
}

/***************************************************************************
 * For the self-test: turn a hex string into bytes.
 * Returns the byte count, or 0 when the string is not hex or does not fit.
 ***************************************************************************/
static size_t hex_to_bytes(const char *hex, unsigned char *out,
                           size_t sizeof_out) {
  size_t i, n = strlen(hex) / 2;

  if (n > sizeof_out)
    return 0;
  for (i = 0; i < n; i++) {
    unsigned char hi = hex[2 * i], lo = hex[2 * i + 1];
    int c1, c2;

    c1 = (hi >= '0' && hi <= '9') ? hi - '0' : (hi | 32) - 'a' + 10;
    c2 = (lo >= '0' && lo <= '9') ? lo - '0' : (lo | 32) - 'a' + 10;
    if (c1 < 0 || c1 > 15 || c2 < 0 || c2 > 15)
      return 0;
    out[i] = (unsigned char)(c1 << 4 | c2);
  }
  return n;
}

/* True for an empty string or for pairs of hex digits. */
static int is_hex(const char *hex) {
  size_t i;

  if (strlen(hex) % 2 != 0)
    return 0;
  for (i = 0; hex[i]; i++) {
    int c = (hex[i] >= '0' && hex[i] <= '9') ? hex[i] - '0'
                                              : (hex[i] | 32) - 'a' + 10;
    if (c < 0 || c > 15)
      return 0;
  }
  return 1;
}

/* For the self-test's messages: what a reply asks for, in words. */
static void describe_followup(char *buf, size_t sizeof_buf,
                              const struct IsakmpFollowup *followup) {
  if (!followup->request)
    sprintf_s(buf, sizeof_buf, "nothing");
  else if (followup->group == 0)
    sprintf_s(buf, sizeof_buf, "the IKEv2 request");
  else
    sprintf_s(buf, sizeof_buf, "the request with group %u", followup->group);
}

/* Decodes one reply and checks the line it must produce, and what it asks
 * to be sent next with our cookie in it, and that it asks for nothing
 * without it. */
static int check_banner(const char *name, const char *hex,
                        const char *expected, int followup_request,
                        unsigned followup_group) {
  unsigned char packet[2048];
  struct BannerOutput banout[1];
  struct IsakmpInfo info;
  size_t length = hex_to_bytes(hex, packet, sizeof(packet));
  int err = 0, is_isakmp;

  if (length == 0 || !is_hex(hex)) {
    LOG(LEVEL_ERROR, "isakmp: selftest: %s: not a hex string\n", name);
    return 1;
  }
  banout_init(banout);
  is_isakmp = isakmp_parse(packet, length, banout, &info) == 0;
  if (!is_isakmp || !banout_is_equal(banout, PROTO_ISAKMP, expected)) {
    const unsigned char *got = banout_string(banout, PROTO_ISAKMP);

    LOG(LEVEL_ERROR,
        "isakmp: selftest: %s (%s):\n  expected \"%s\"\n  got      "
        "\"%.*s\"\n",
        name, is_isakmp ? "wrong line" : "not recognised as ISAKMP",
        expected, is_isakmp ? (int)banout_string_length(banout, PROTO_ISAKMP) : 0,
        got == NULL ? "" : (const char *)got);
    err = 1;
  }
  if (is_isakmp) {
    struct IsakmpFollowup want = {followup_request, followup_group};
    struct IsakmpFollowup got = isakmp_followup_of(&info, 1);
    char a[48], b[48];

    if (got.request != want.request || got.group != want.group) {
      describe_followup(a, sizeof(a), &got);
      describe_followup(b, sizeof(b), &want);
      LOG(LEVEL_ERROR, "isakmp: selftest: %s: asks for %s, wanted %s\n",
          name, a, b);
      err = 1;
    }
    if (isakmp_followup_of(&info, 0).request) {
      LOG(LEVEL_ERROR, "isakmp: selftest: %s: asks for a request without "
                       "the cookie\n",
          name);
      err = 1;
    }
  }
  banout_release(banout);
  return err;
}

int isakmp_selftest(void) {
  int err = 0;
  size_t i;

  /* Replies captured from live gateways on UDP 4500, with some constructed
   * next to them: the line each must produce, and what each asks to be
   * sent next. */
  static const struct {
    const char *name;
    const char *packet;
    const char *expected;
    int followup_request;
    unsigned followup_group;
  } cases[] = {
    {"ikev1_handshake_dpd",
     /* 85.132.24.90: Main Mode handshake, the lifetime as a 4-byte value, one vendor ID */
        "000000009f767c458a7b88b56d5bf8d0f5f02cac011002000000000000000068"
        "0d00003800000001000000010000002c01010001000000240101000080010005"
        "800200028003000180040002800b0001000c00040000708000000014afcad713"
        "68a1f1c96b8696fc77570100",
        "IKEv1 Main Mode handshake SA=(Enc=3DES Hash=SHA1 Auth=PSK "
        "Group=2:modp1024 LifeType=Seconds LifeDuration=28800) "
        "VID=afcad71368a1f1c96b8696fc77570100(Dead Peer Detection v1.0)", 0, 0},
    {"ikev1_handshake_six_vid",
     /* 178.76.0.118: Main Mode handshake with six vendor IDs (a Windows 8 host) */
        "000000004164d839832b70691ee56c87951e2f040110020000000000000000d0"
        "0d00003800000001000000010000002c01010001000000240101000080010005"
        "800200028004000280030001800b0001000c0004000070800d0000181e2b5169"
        "05991c7d7c96fcbfb587e461000000090d0000144a131c81070358455c5728f2"
        "0e95452f0d00001490cb80913ebb696e086381b5ec427b1f0d0000144048b7d5"
        "6ebce88525e7de7f00d6c2d30d000014fb1de3cdf341b7ea16b7e5be0855f120"
        "00000014e3a5966a76379fe707228231e5ce8652",
        "IKEv1 Main Mode handshake SA=(Enc=3DES Hash=SHA1 Group=2:modp1024 "
        "Auth=PSK LifeType=Seconds LifeDuration=28800) "
        "VID=1e2b516905991c7d7c96fcbfb587e46100000009(Windows-8) "
        "VID=4a131c81070358455c5728f20e95452f(RFC 3947 NAT-T) "
        "VID=90cb80913ebb696e086381b5ec427b1f(draft-ietf-ipsec-nat-t-ike-02) "
        "VID=4048b7d56ebce88525e7de7f00d6c2d3(IKE Fragmentation) "
        "VID=fb1de3cdf341b7ea16b7e5be0855f120(MS-Negotiation Discovery "
        "Capable) VID=e3a5966a76379fe707228231e5ce8652(IKE CGA version 1)", 0, 0},
    {"ikev1_handshake_no_vid",
     /* 85.132.66.234: Main Mode handshake, the lifetime in the 2-byte form, no vendor ID */
        "00000000bde5c099b2c17ac9969fce4f44418252011002000000000000000050"
        "0000003400000001000000010000002801010001000000200101000080010005"
        "800200028004000280030001800b0001800c7080",
        "IKEv1 Main Mode handshake SA=(Enc=3DES Hash=SHA1 Group=2:modp1024 "
        "Auth=PSK LifeType=Seconds LifeDuration=28800)", 0, 0},
    {"ikev1_notify_no_proposal",
     /* 85.132.24.44: refusal: a gateway that speaks only IKEv2 */
        "000000005bc8fbbc9255e8fcf1a11f99ceac3c480b100500dfc2da6a00000028"
        "0000000c000000010100000e",
        "IKEv1 notify NO-PROPOSAL-CHOSEN", 1, 0},
    {"ikev1_handshake_ikefrag20",
     /* 85.132.66.218: Main Mode handshake with a 20-byte fragmentation vendor ID */
        "00000000cb91ce37ea1893074d9ac8c3328e10c6011002000000000000000068"
        "0d00003400000001000000010000002801010001000000200101000080010005"
        "800200028004000280030001800b0001800c7080000000184048b7d56ebce885"
        "25e7de7f00d6c2d3c0000000",
        "IKEv1 Main Mode handshake SA=(Enc=3DES Hash=SHA1 Group=2:modp1024 "
        "Auth=PSK LifeType=Seconds LifeDuration=28800) "
        "VID=4048b7d56ebce88525e7de7f00d6c2d3c0000000(IKE Fragmentation)", 0, 0},
    {"ikev2_handshake",
     /* 31.170.236.99: IKEv2 IKE_SA_INIT reply to ike-scan's IKEv2 request */
        "00000000b0c11fde5a48f67edbb5976c6e62c790212022200000000000000186"
        "220000300000002c010100040300000c0100000c800e00800300000802000002"
        "030000080300000200000008040000022800008800020000b8755392770588e0"
        "92d434b4f845a796918b83694850e3327c9b4a1b1506e3d6a83b15c19752da56"
        "3af208c5cda8b63e9318550adcf441f43a12d1215c415e84f3b3cdc5a4233fc3"
        "6770fe87833c1454fa6350bc679d91df93ca85676c1852f3f945873ad4d527e8"
        "44d33f824d07c0a8cdc614c8308e70a3c6c08af44d3cf8e12b000044bf4cc7fc"
        "d401ea74f748da78c4534f3b3813b6a72e14923ee05af0d0073561cb657b52ba"
        "5bd689bbddbdffe6cc9af5988a1859dfab6468bd625135aa6d862f852b000017"
        "434953434f2d44454c4554452d524541534f4e2900003b434953434f28434f50"
        "5952494748542926436f7079726967687420286329203230303920436973636f"
        "2053797374656d732c20496e632e2b0000080000402e000000144048b7d56ebc"
        "e88525e7de7f00d6c2d3",
        "IKEv2 IKE_SA_INIT handshake SA=(Enc=AES-CBC KeyLength=128 "
        "PRF=HMAC-SHA1 Integ=HMAC-SHA1-96 DH=modp1024) KE=DH2 Nonce "
        "VID=434953434f2d44454c4554452d524541534f4e(CISCO-DELETE-REASON) "
        "VID=434953434f28434f505952494748542926436f7079726967687420286329203230303920436973636f2053797374656d732c20496e632e(CISCO(COPYRIGHT)&Copyright "
        "(c) 2009 Cisco Systems, Inc.) notify IKEV2_FRAGMENTATION_SUPPORTED "
        "VID=4048b7d56ebce88525e7de7f00d6c2d3(IKE Fragmentation)", 0, 0},
    {"ikev2_handshake_no_marker",
     /* 85.132.24.243: IKEv2 IKE_SA_INIT reply that leaves out the non-ESP marker on port 4500 */
        "f1446beac29636ca72177318ef24adbb21202220000000000000014e22000030"
        "0000002c010100040300000c0100000c800e0100030000080200000203000008"
        "0300000200000008040000022800008800020000064f3084e9410a7d5395cc30"
        "e08decdebee45fb328df78431fa1a7b004a94cbeda316b1ad05164db9672cc1f"
        "12b8ef83da5f006511763570e508f0cd17514a727defe1c8e1f8878a6bbd6d16"
        "55bea413b3389ae78eb76aebc03943d10c75c92c216a3071fbd112bdc726cd7a"
        "48a74f232ef3692bdadc6a3ec10836d475767e1e2b000024d53a29cca6013d04"
        "e3d7725aa0e12a005972a4112a8acda2dbe65ac805c699702b00001743495343"
        "4f2d44454c4554452d524541534f4e2b000013434953434f56504e2d5245562d"
        "30322b000017434953434f2d44594e414d49432d524f55544500000015464c45"
        "5856504e2d535550504f52544544",
        "IKEv2 IKE_SA_INIT handshake SA=(Enc=AES-CBC KeyLength=256 "
        "PRF=HMAC-SHA1 Integ=HMAC-SHA1-96 DH=modp1024) KE=DH2 Nonce "
        "VID=434953434f2d44454c4554452d524541534f4e(CISCO-DELETE-REASON) "
        "VID=434953434f56504e2d5245562d3032(CISCOVPN-REV-02) "
        "VID=434953434f2d44594e414d49432d524f555445(CISCO-DYNAMIC-ROUTE) "
        "VID=464c455856504e2d535550504f52544544(FLEXVPN-SUPPORTED)", 0, 0},
    {"ikev2_notify_no_proposal",
     /* 85.132.24.44: IKEv2 refusal of the offer */
        "00000000d76d4330a69d24300000000000000000292022200000000000000024"
        "000000080000000e",
        "IKEv2 IKE_SA_INIT notify NO_PROPOSAL_CHOSEN", 0, 0},
    {"ikev2_notify_invalid_ke",
     /* 85.132.27.162: IKEv2: the offer is accepted, another Diffie-Hellman group is asked for */
        "00000000bd69fe29f8391b590000000000000000292022200000000000000026"
        "0000000a000000110013",
        "IKEv2 IKE_SA_INIT notify INVALID_KE_PAYLOAD(DH 19)", 1, 19},
    {"ikev2_notify_invalid_ke_2",
     /* constructed: constructed: the capture above, naming group 2 */
        "00000000bd69fe29f8391b590000000000000000292022200000000000000026"
        "0000000a000000110002",
        "IKEv2 IKE_SA_INIT notify INVALID_KE_PAYLOAD(DH 2)", 1, 2},
    {"ikev2_notify_invalid_ke_5",
     /* constructed: constructed: the capture above, naming group 5 */
        "00000000bd69fe29f8391b590000000000000000292022200000000000000026"
        "0000000a000000110005",
        "IKEv2 IKE_SA_INIT notify INVALID_KE_PAYLOAD(DH 5)", 1, 5},
    {"ikev2_notify_invalid_ke_20",
     /* constructed: constructed: the capture above, naming group 20 */
        "00000000bd69fe29f8391b590000000000000000292022200000000000000026"
        "0000000a000000110014",
        "IKEv2 IKE_SA_INIT notify INVALID_KE_PAYLOAD(DH 20)", 1, 20},
    {"ikev2_notify_invalid_ke_bare",
     /* constructed: constructed: INVALID_KE_PAYLOAD that names no group */
        "00000000bd69fe29f8391b590000000000000000292022200000000000000024"
        "0000000800000011",
        "IKEv2 IKE_SA_INIT notify INVALID_KE_PAYLOAD", 0, 0},
    {"ikev1_notify_spi16_1",
     /* 31.170.236.18: refusal with the 16-byte ISAKMP SPI in the notify */
        "00000000da2868f413f7e4b4f972d2d9d9c841f80b1005000000000000000040"
        "00000024000000010110000eda2868f413f7e4b4f972d2d9d9c841f800080004"
        "00000000",
        "IKEv1 notify NO-PROPOSAL-CHOSEN(0008000400000000)", 1, 0},
    {"ikev1_notify_spi16_2",
     /* 85.132.122.218: refusal with the 16-byte ISAKMP SPI in the notify */
        "00000000ad24fbd5c25ccb4520189242af36965e0b1005009b3823b000000038"
        "0000001c000000010110000ead24fbd5c25ccb4520189242af36965e",
        "IKEv1 notify NO-PROPOSAL-CHOSEN", 1, 0},
    {"ikev1_notify_spi16_3",
     /* 85.132.24.69: refusal with the 16-byte ISAKMP SPI in the notify */
        "000000001a734352d7214db28fac015d9a64b6090b100500ed13e4be00000038"
        "0000001c000000010110000e1a734352d7214db28fac015d9a64b609",
        "IKEv1 notify NO-PROPOSAL-CHOSEN", 1, 0},
    {"ikev1_notify_spi16_4",
     /* 85.132.27.88: refusal with the 16-byte ISAKMP SPI in the notify */
        "000000006a6c07831b631c9300000000000000000b1005000000000000000038"
        "0000001c000000010110000e6a6c07831b631c933f1956cc509351af",
        "IKEv1 notify NO-PROPOSAL-CHOSEN", 1, 0},
    {"ikev1_notify_spi16_5",
     /* 85.132.65.18: refusal with the 16-byte ISAKMP SPI in the notify */
        "000000008568cdfbf1bf0d8b10e36d23311bf1b20b100500e3642f4600000038"
        "0000001c000000010110000e8568cdfbf1bf0d8b10e36d23311bf1b2",
        "IKEv1 notify NO-PROPOSAL-CHOSEN", 1, 0},
    {"ikev1_notify_spi16_6",
     /* 85.132.65.19: refusal with the 16-byte ISAKMP SPI in the notify */
        "0000000038a90ea2359bb0023ad7f3607d4a56cb0b100500958d54b700000038"
        "0000001c000000010110000e38a90ea2359bb0023ad7f3607d4a56cb",
        "IKEv1 notify NO-PROPOSAL-CHOSEN", 1, 0},
    {"ikev1_notify_spi16_7",
     /* 94.20.63.211: refusal with the 16-byte ISAKMP SPI in the notify */
        "000000007daa3120a1c41720525d82ab33209e9a0b1005000e2a035400000066"
        "0000004a000000010110000e7daa3120a1c41720525d82ab33209e9a800c0001"
        "00060022436f756c64206e6f742066696e642061636365707461626c65207072"
        "6f706f73616c80080000",
        "IKEv1 notify "
        "NO-PROPOSAL-CHOSEN(800c000100060022436f756c64206e6f742066696e642061636365707461626c652070726f706f73616c80080000)", 1, 0},
    {"ikev2_notify_spi8_synthetic",
     /* constructed: constructed: IKEv2 notify that carries an 8-byte SPI before its data */
        "000000001122334455667788000000000000000029202220000000000000002e"
        "0000001201080011a1a1a1a1a1a1a1a10013",
        "IKEv2 IKE_SA_INIT notify INVALID_KE_PAYLOAD(DH 19)", 1, 19},
  };

  /* Datagrams that are not ISAKMP. The parser must refuse them, so that
   * the caller keeps the raw output of default_udp_parse(). */
  static const struct {
    const char *name;
    const char *packet;
  } refused[] = {
      {"empty datagram", ""},
      {"shorter than the 28-byte header", "00000000112233445566778800000000000000000110020000000000"},
      {"header longer than the datagram", "0000000011223344556677880000000000000000011002000000000000000054"},
      {"a payload announced but not present", "000000001122334455667788000000000000000001100200000000000000001c"},
      {"payload running past the message", "000000001122334455667788000000000000000001100200000000000000002400000010"},
      {"payload shorter than its own header", "000000001122334455667788000000000000000001100200000000000000002000000002"},
      {"unknown version", "000000001122334455667788000000000000000001300200000000000000001c"},
  };

  for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++)
    err |= check_banner(cases[i].name, cases[i].packet, cases[i].expected,
                        cases[i].followup_request, cases[i].followup_group);

  /* A header and nothing else is a valid message. */
  err |= check_banner("bare header", "000000001122334455667788000000000000000000100500000000000000001c", "IKEv1", 0, 0);

  for (i = 0; i < sizeof(refused) / sizeof(refused[0]); i++) {
    unsigned char packet[2048];
    struct BannerOutput banout[1];
    struct IsakmpInfo info;
    size_t length = hex_to_bytes(refused[i].packet, packet, sizeof(packet));
    int is_isakmp;

    if (!is_hex(refused[i].packet)) {
      LOG(LEVEL_ERROR, "isakmp: selftest: %s: not a hex string\n",
          refused[i].name);
      err = 1;
      continue;
    }
    banout_init(banout);
    is_isakmp = isakmp_parse(packet, length, banout, &info) == 0;
    banout_release(banout);
    if (is_isakmp) {
      LOG(LEVEL_ERROR, "isakmp: selftest: %s: accepted as ISAKMP\n",
          refused[i].name);
      err = 1;
    }
  }

  /* What the probes stamp must be what a reply is checked against. */
  {
    static const unsigned long long seqnos[] = {0, 1, 0x11223344,
                                                0xFFFFFFFFULL};
    unsigned char plain[84], natt[88], expected[8];

    memset(plain, 0, sizeof(plain));
    memset(natt, 0, sizeof(natt));
    for (i = 0; i < sizeof(seqnos) / sizeof(seqnos[0]); i++) {
      isakmp_set_cookie(plain, sizeof(plain), seqnos[i]);
      isakmp_nat_set_cookie(natt, sizeof(natt), seqnos[i]);
      cookie_bytes(expected, seqnos[i]);
      if (memcmp(plain, expected, 8) != 0 ||
          memcmp(natt + 4, expected, 8) != 0 ||
          memcmp(natt, "\0\0\0\0", 4) != 0) {
        LOG(LEVEL_ERROR,
            "isakmp: selftest: cookie for seqno %#llx does not match the "
            "reply check\n",
            seqnos[i]);
        err = 1;
      }
    }
  }

  return err;
}
