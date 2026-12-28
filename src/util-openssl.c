#include <assert.h>
#include <stdio.h>
#include <string.h>

#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include "logger.h"
#include "util-openssl.h"

/* The length of an ASN1_STRING. OpenSSL 4.1 renamed the accessor, and the
 * static build links OpenSSL 3.0, which has only the old name. */
#if OPENSSL_VERSION_NUMBER >= 0x40100000L
#define ASN1_LENGTH(x) ASN1_STRING_get_length((x))
#else
#define ASN1_LENGTH(x) ASN1_STRING_length((x))
#endif

char *ipaddr_to_asc(const unsigned char *p, int len) {
  /*
   * 40 is enough space for the longest IPv6 address + nul terminator byte
   * XXXX:XXXX:XXXX:XXXX:XXXX:XXXX:XXXX:XXXX\0
   */
  char buf[40], *out;
  ptrdiff_t i = 0, bytes = 0;
  size_t remain = 0;

  switch (len) {
  case 4: /* IPv4 */
    snprintf(buf, sizeof(buf), "%u.%u.%u.%u", p[0], p[1], p[2], p[3]);
    break;
    /* TODO possibly combine with static i2r_address() in v3_addr.c */
  case 16: /* IPv6 */
    for (out = buf, i = 8, remain = sizeof(buf); i-- > 0 && bytes >= 0;
         remain -= bytes, out += bytes) {
      const char *template = (i > 0 ? "%X:" : "%X");

      bytes = (ptrdiff_t)snprintf(out, remain, template, p[0] << 8 | p[1]);
      p += 2;
    }
    break;
  default:
    snprintf(buf, sizeof(buf), "<invalid length=%d>", len);
    break;
  }
  return OPENSSL_strdup(buf);
}

int nid_id_on_SmtpUTF8Mailbox = NID_undef;
int nid_XmppAddr = NID_undef;
int nid_SRVName = NID_undef;
int nid_NAIRealm = NID_undef;
int nid_KRB5PrincipalName = NID_undef;
int nid_DomainController = NID_undef;
int nid_CiscoDlswTConnOperTable = NID_undef;
int nid_AttributeSyntaxVendor = NID_undef;

int add_ext_obj(const char *oid, const char *sn, const char *ln) {
  int res;
  res = OBJ_txt2nid(oid);
  if (res != NID_undef) {
    return res;
  }
  res = OBJ_create(oid, sn, ln);
  return res;
}

void init_openssl_ext_obj() {
  nid_id_on_SmtpUTF8Mailbox =
      add_ext_obj(OID_id_on_SmtpUTF8Mailbox, SN_id_on_SmtpUTF8Mailbox,
                  LN_id_on_SmtpUTF8Mailbox);
  assert(nid_id_on_SmtpUTF8Mailbox != NID_undef);
  nid_XmppAddr = add_ext_obj(OID_XmppAddr, SN_XmppAddr, LN_XmppAddr);
  assert(nid_XmppAddr != NID_undef);
  nid_SRVName = add_ext_obj(OID_SRVName, SN_SRVName, LN_SRVName);
  assert(nid_SRVName != NID_undef);
  nid_NAIRealm = add_ext_obj(OID_NAIRealm, SN_NAIRealm, LN_NAIRealm);
  assert(nid_NAIRealm != NID_undef);
  nid_KRB5PrincipalName = add_ext_obj(
      OID_KRB5PrincipalName, SN_KRB5PrincipalName, LN_KRB5PrincipalName);
  assert(nid_KRB5PrincipalName != NID_undef);
  nid_DomainController = add_ext_obj(OID_DomainController, SN_DomainController,
                                     LN_DomainController);
  assert(nid_DomainController != NID_undef);
  nid_CiscoDlswTConnOperTable =
      add_ext_obj(OID_CiscoDlswTConnOperTable, SN_CiscoDlswTConnOperTable,
                  LN_CiscoDlswTConnOperTable);
  assert(nid_CiscoDlswTConnOperTable != NID_undef);
  nid_AttributeSyntaxVendor =
      add_ext_obj(OID_AttributeSyntaxVendor, SN_AttributeSyntaxVendor,
                  LN_AttributeSyntaxVendor);
  assert(nid_AttributeSyntaxVendor != NID_undef);
}

int GENERAL_NAME_simple_print(BIO *out, GENERAL_NAME *gen) {
  char *tmp;
  int nid;
  int ret = -2;

  switch (gen->type) {
  case GEN_OTHERNAME:
    nid = OBJ_obj2nid(gen->d.otherName->type_id);
    switch (nid) {
    case NID_ms_upn:
      ret = ASN1_STRING_print_ex(out, gen->d.otherName->value->value.utf8string,
                                 0);
      if (ret < 0) {
        ret = -1;
      } else {
        ret = 1;
      }
      break;
    default:
      if (nid == NID_undef) {
        char sz_obj[256];
        int len_sz_obj;
        len_sz_obj =
            OBJ_obj2txt(sz_obj, sizeof(sz_obj), gen->d.otherName->type_id, 0);
        LOG(LEVEL_WARNING,
            "[GENERAL_NAME_simple_print] unknown GEN_OTHERNAME oid %d(%.*s)\n",
            nid, len_sz_obj, sz_obj);
      } else if (nid == nid_XmppAddr || nid == nid_NAIRealm ||
                 nid == nid_id_on_SmtpUTF8Mailbox) {
        ret = ASN1_STRING_print_ex(
            out, gen->d.otherName->value->value.utf8string, 0);
        if (ret < 0) {
          ret = -1;
        } else {
          ret = 1;
        }
      } else if (nid == nid_SRVName || nid == nid_AttributeSyntaxVendor) {
        ret = ASN1_STRING_print_ex(out,
                                   gen->d.otherName->value->value.ia5string, 0);
        if (ret < 0) {
          ret = -1;
        } else {
          ret = 1;
        }
      } else if (nid == nid_KRB5PrincipalName || nid == nid_DomainController ||
                 nid == nid_CiscoDlswTConnOperTable || nid == NID_description ||
                 nid == NID_id_on_permanentIdentifier ||
                 nid == NID_organizationName) {
        char sz_obj[256];
        int len_sz_obj;
        len_sz_obj =
            OBJ_obj2txt(sz_obj, sizeof(sz_obj), gen->d.otherName->type_id, 0);
        LOG(LEVEL_INFO,
            "[GENERAL_NAME_simple_print] unknown GEN_OTHERNAME oid %d(%.*s)\n",
            nid, len_sz_obj, sz_obj);
      } else {
        char sz_obj[256];
        int len_sz_obj;
        len_sz_obj =
            OBJ_obj2txt(sz_obj, sizeof(sz_obj), gen->d.otherName->type_id, 0);
        LOG(LEVEL_WARNING,
            "[GENERAL_NAME_simple_print] unknown GEN_OTHERNAME oid %d(%.*s)\n",
            nid, len_sz_obj, sz_obj);
      }
      break;
    }
    break;
  case GEN_DNS:
  case GEN_EMAIL:
  case GEN_URI:
    ret = ASN1_STRING_print_ex(out, gen->d.ia5, 0);
    if (ret < 0) {
      ret = -1;
    } else {
      ret = 1;
    }
    break;
  case GEN_DIRNAME:
    ret = X509_NAME_print_ex(out, gen->d.dirn, 0, XN_FLAG_ONELINE);
    if (ret != 1) {
      ret = -1;
    }
    break;
  case GEN_IPADD:
    /* OpenSSL 4 keeps the bytes of an ASN1_STRING to itself: only the
     * accessors reach them. */
    tmp = ipaddr_to_asc(ASN1_STRING_get0_data(gen->d.ip),
                        (int)ASN1_LENGTH(gen->d.ip));
    if (tmp == NULL)
      return -1;
    ret = BIO_printf(out, "%s", tmp);
    if (ret < 0) {
      ret = -1;
    } else {
      ret = 1;
    }
    OPENSSL_free(tmp);
    break;
  case GEN_RID:
    ret = i2a_ASN1_OBJECT(out, gen->d.rid);
    if (ret < 0) {
      ret = -1;
    } else {
      ret = 1;
    }
    break;
  default:
    LOG(LEVEL_WARNING, "[GENERAL_NAME_simple_print] unknown type %d",
        gen->type);
  }

  return ret;
}

int util_openssl_selftest() {

  int res;
  res = OBJ_txt2nid("1.3.6.1.5.5.7.8.5");
  if (res == NID_undef) {
    LOG(LEVEL_ERROR, "NID for XmppAddr not defined\n");
    return 1;
  }

  res = OBJ_txt2nid("1.3.6.1.4.1.311.25.1");
  if (res == NID_undef) {
    LOG(LEVEL_ERROR, "NID for MS Domain Controller not defined\n");
    return 1;
  }

  /* An IP address in a subjectAltName (GEN_IPADD): IPv4 as a dotted quad,
   * IPv6 as its eight groups, and anything else as the invalid length it
   * is. */
  {
    static const unsigned char v4[4] = {192, 0, 2, 1};
    static const unsigned char v6[16] = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0,
                                         0,    0,    0,    0,    0, 0, 0, 1};
    static const struct {
      const unsigned char *bytes;
      int len;
      const char *text;
    } addrs[] = {
        {v4, sizeof(v4), "192.0.2.1"},
        {v6, sizeof(v6), "2001:DB8:0:0:0:0:0:1"},
        {v4, 3, "<invalid length=3>"},
    };
    size_t i;

    for (i = 0; i < sizeof(addrs) / sizeof(addrs[0]); i++) {
      GENERAL_NAME *gen = GENERAL_NAME_new();
      BIO *out = BIO_new(BIO_s_mem());
      size_t want = strlen(addrs[i].text);
      char text[64];
      int ok;

      gen->type = GEN_IPADD;
      gen->d.ip = ASN1_OCTET_STRING_new();
      ok = gen->d.ip != NULL && out != NULL &&
           ASN1_OCTET_STRING_set(gen->d.ip, addrs[i].bytes, addrs[i].len) ==
               1 &&
           GENERAL_NAME_simple_print(out, gen) == 1 &&
           BIO_read(out, text, sizeof(text)) == (int)want &&
           memcmp(text, addrs[i].text, want) == 0;
      GENERAL_NAME_free(gen);
      BIO_free(out);
      if (!ok) {
        LOG(LEVEL_ERROR, "an IP address of %d bytes in a subjectAltName is "
                         "not printed as \"%s\"\n",
            addrs[i].len, addrs[i].text);
        return 1;
      }
    }
  }

  return 0;
}