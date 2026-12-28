/*
    Reads in UDP payload templates.

    This supports two formats. The first format is the "nmap-payloads" file
    included with the nmap port scanner.

    The second is the "libpcap" format that reads in real packets,
    extracting just the payloads, associated them with the destination
    UDP port.

 */
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "logger.h"
#include "massip-port.h"
#include "massip.h"
#include "proto-coap.h" /* constrained app proto for IoT udp/5683*/
#include "proto-dns.h"
#include "proto-isakmp.h"
#include "proto-memcached.h"
#include "proto-ntp.h"
#include "proto-preprocess.h" /* parse packets */
#include "proto-snmp.h"
#include "proto-zeroaccess.h" /* botnet p2p protocol */
#include "rawsock-pcapfile.h" /* for reading payloads from pcap files */
#include "templ-payloads.h"
#include "util-cross.h"
#include "util-malloc.h"

struct PayloadUDP_Item {
  unsigned port;
  unsigned source_port; /* not used yet */
  size_t length;
  unsigned xsum;
  unsigned rarity;
  SET_COOKIE set_cookie;
  unsigned char buf[1];
};
struct PayloadUDP_Default {
  unsigned port;
  unsigned source_port;
  size_t length;
  unsigned xsum;
  SET_COOKIE set_cookie;
  char *buf;
};

struct PayloadsUDP {
  size_t count;
  size_t max;
  struct PayloadUDP_Item **list;
};

#define DEFAULT_LEN ((size_t)-1)

struct PayloadUDP_Default hard_coded_oproto_payloads[] = {
    /* ECHO protocol - echoes back whatever we send */
    {47, 65536, 4, 0, 0, "\0\0\0\0"},
    {0, 0, 0, 0, 0}};

struct PayloadUDP_Default hard_coded_udp_payloads[] = {
    /* ECHO protocol - echoes back whatever we send */
    {7, 65536, 12, 0, 0, "masscan-test 0x00000000"},

    /* QOTD - quote of the day (amplifier) */
    {17, 65536, 12, 0, 0, "masscan-test"},

    /* chargen - character generator (amplifier) */
    {19, 65536, 12, 0, 0, "masscan-test"},

    {
        53, 65536, 0x1f, 0, dns_set_cookie,
        /* 00 */
        "\x50\xb6"          /* transaction id */
        /* 02 */ "\x01\x20" /* query */
        /* 04 */ "\x00\x01" /* query = 1 */
        /* 06 */ "\x00\x00\x00\x00\x00\x00"
        /* 0c */ "\x07"
        "version"
        "\x04"
        "bind"
        "\x00"
        /* 1b */ "\x00\x10" /* TXT */
        /* 1d */ "\x00\x03" /* CHAOS */
                            /* 1f */
    },
    {123, 65536, 48, 0, ntp_set_cookie,
     "\x17\x00\x03\x2a\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
     "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
     "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"},
    {
        137, 65536, 50, 0, dns_set_cookie,
        "\xab\x12"                         /* transaction id */
        "\x00\x00"                         /* query */
        "\x00\x01\x00\x00\x00\x00\x00\x00" /* one question */
        "\x20"                             /*name length*/
        "CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        "\x00"
        "\x00\x21" /* type = nbt */
        "\x00\x01" /* class = iternet*/
    },
    {161, 65536, 59, 0, snmp_set_cookie,
     "\x30"
     "\x39"
     "\x02\x01\x00" /* version */
     "\x04\x06"
     "public" /* community = public */
     "\xa0"
     "\x2c"                     /* type = GET */
     "\x02\x04\x00\x00\x00\x00" /* transaction id = ???? */
     "\x02\x01\x00"             /* error = 0 */
     "\x02\x01\x00"             /* error index = 0 */
     "\x30\x1e"
     "\x30\x0d"
     "\x06\x09\x2b\x06\x01\x80\x02\x01\x01\x01\x00" /*sysName*/
     "\x05\x00" /*^^^^_____IDS LULZ HAH HA HAH*/
     "\x30\x0d"
     "\x06\x09\x2b\x06\x01\x80\x02\x01\x01\x05\x00" /*sysDesc*/
     "\x05\x00"}, /*^^^^_____IDS LULZ HAH HA HAH*/

    /* UPnP SSDP - Univeral Plug-n-Play Simple Service Discovery Protocol */
    {1900, 65536, DEFAULT_LEN, 0, 0,
     "M-SEARCH * HTTP/1.1\r\n"
     "HOST: 239.255.255.250:1900\r\n"
     "MAN: \"ssdp:discover\"\r\n"
     "MX: 1\r\n"
     "ST: ssdp:all\r\n"
     "USER-AGENT: unix/1.0 UPnP/1.1 masscan/1.x\r\n"},

    {5060, 65536, DEFAULT_LEN, 0, 0,
     "OPTIONS sip:carol@chicago.com SIP/2.0\r\n"
     "Via: SIP/2.0/UDP pc33.atlanta.com;branch=z9hG4bKhjhs8ass877\r\n"
     "Max-Forwards: 70\r\n"
     "To: <sip:carol@chicago.com>\r\n"
     "From: Alice <sip:alice@atlanta.com>;tag=1928301774\r\n"
     "Call-ID: a84b4c76e66710\r\n"
     "CSeq: 63104 OPTIONS\r\n"
     "Contact: <sip:alice@pc33.atlanta.com>\r\n"
     "Accept: application/sdp\r\n"
     "Content-Length: 0\r\n"},

    /* CoAP (contrained app proto for IoT) GET /.well-known/core request */
    {5683, 65536, 21, 0, coap_udp_set_cookie,
     "\x40"     /* ver=1 type=con */
     "\x01"     /* code=GET */
     "\x01\xce" /* message id (changed by set-cookie) */
     "\xbb"     /* ".well-known */
     "\x2e\x77\x65\x6c\x6c\x2d\x6b\x6e\x6f\x77\x6e"
     "\x04" /* "core" */
     "\x63\x6f\x72\x65"

    },

    /* memcached "stats" request. This looks for memcached systems that can
     * be used for DDoS amplifiers */
    {11211, 65536, 15, 0, memcached_udp_set_cookie,
     "\x00\x00\x00\x00\x00\x01\x00\x00stats\r\n"},

    /* IKE / IPsec phase 1 Main Mode SA request (RFC 2408, RFC 2409):
     * one proposal with a single transform — 3DES-CBC, SHA1, pre-shared
     * key, DH group 2, 28800 seconds. A live gateway answers with its own
     * SA or a Notify; either identifies IKE. */
    {500, 65536, 84, 0, isakmp_set_cookie,
     /* ISAKMP header, 28 bytes */
     "\x00\x00\x00\x00\x00\x00\x00\x00" /* initiator cookie (stamped per probe) */
     "\x00\x00\x00\x00\x00\x00\x00\x00" /* responder cookie: zero */
     "\x01"                                     /* next payload = SA */
     "\x10"                                     /* version 1.0 */
     "\x02"                                     /* exchange = identity protection (main mode) */
     "\x00"                                     /* flags */
     "\x00\x00\x00\x00"                      /* message id */
     "\x00\x00\x00\x54"                      /* length = 84 */
     /* SA payload, 56 bytes */
     "\x00\x00\x00\x38"                      /* next=none, length = 56 */
     "\x00\x00\x00\x01"                      /* DOI = IPsec */
     "\x00\x00\x00\x01"                      /* situation = identity only */
     /* proposal payload, 44 bytes */
     "\x00\x00\x00\x2c"                      /* next=none, length = 44 */
     "\x01\x01\x00\x01"                      /* prop#1, proto=ISAKMP, SPI=0, 1 transform */
     /* transform payload, 36 bytes */
     "\x00\x00\x00\x24"                      /* next=none, length = 36 */
     "\x01\x01\x00\x00"                      /* transform#1, KEY_IKE, reserved */
     "\x80\x01\x00\x05"                      /* encryption = 3DES-CBC */
     "\x80\x02\x00\x02"                      /* hash = SHA1 */
     "\x80\x03\x00\x01"                      /* auth = pre-shared key */
     "\x80\x04\x00\x02"                      /* group = MODP-1024 */
     "\x80\x0b\x00\x01"                      /* life type = seconds */
     "\x00\x0c\x00\x04\x00\x00\x70\x80"},          /* duration = 28800 as a 4-byte value: type, value length (4), value */

    /* NAT-T IKE (RFC 3948): the same request behind the 4-byte non-ESP
     * marker (zeroes), which tells IKE from ESP-in-UDP on port 4500. The
     * datagram is 88 bytes, but the ISAKMP header's length counts the
     * message alone (84): the marker is not part of the message. */
    {4500, 65536, 88, 0, isakmp_nat_set_cookie,
     "\x00\x00\x00\x00"                      /* non-ESP marker */
     "\x00\x00\x00\x00\x00\x00\x00\x00"      /* initiator cookie (stamped per probe) */
     "\x00\x00\x00\x00\x00\x00\x00\x00"      /* responder cookie: zero */
     "\x01\x10\x02\x00"
     "\x00\x00\x00\x00"
     "\x00\x00\x00\x54"                      /* length = 84, marker not counted */
     "\x00\x00\x00\x38"
     "\x00\x00\x00\x01"
     "\x00\x00\x00\x01"
     "\x00\x00\x00\x2c"
     "\x01\x01\x00\x01"
     "\x00\x00\x00\x24"
     "\x01\x01\x00\x00"
     "\x80\x01\x00\x05"
     "\x80\x02\x00\x02"
     "\x80\x03\x00\x01"
     "\x80\x04\x00\x02"
     "\x80\x0b\x00\x01"
     "\x00\x0c\x00\x04\x00\x00\x70\x80"},          /* duration = 28800 as a 4-byte value: type, value length (4), value */

    // 16464,16465,16470, 16471
    {16464, 65536, zeroaccess_getL_length, 0, 0, zeroaccess_getL},
    {16465, 65536, zeroaccess_getL_length, 0, 0, zeroaccess_getL},
    {16470, 65536, zeroaccess_getL_length, 0, 0, zeroaccess_getL},
    {16471, 65536, zeroaccess_getL_length, 0, 0, zeroaccess_getL},

    /* Quake 3 (amplifier)
     * http://blog.alejandronolla.com/2013/06/24/amplification-ddos-attack-with-quake3-servers-an-analysis-1-slash-2/
     */
    {27960, 65536, DEFAULT_LEN, 0, 0,
     "\xFF\xFF\xFF\xFF\x67\x65\x74\x73\x74\x61\x74\x75\x73\x10"},

    {0, 0, 0, 0, 0}};

/* An IKEv2 IKE_SA_INIT request (RFC 7296) as the follow-up sends it.
 * The Security Association payload holds two proposals, as section 2.7
 * has AEAD ciphers proposed apart from the rest: classic ciphers with
 * their integrity algorithms first, then AES-GCM with no integrity of
 * its own. The requests differ in the Key Exchange payload only: one per
 * group, named after it.
 */
#define ISAKMP_V2_SA \
     "\x22\x00\x00\xfc"                        /* SA payload: next payload = KE, length = 252 */ \
     "\x02\x00\x00\xa8"                        /* proposal 1: another follows, length = 168 */ \
     "\x01\x01\x00\x13"                        /* proposal #1, protocol = IKE, SPI size 0, 19 transforms */ \
     "\x03\x00\x00\x0c\x01\x00\x00\x0c\x80\x0e\x01\x00" /* more transform: encryption = AES-CBC, key length 256 */ \
     "\x03\x00\x00\x0c\x01\x00\x00\x0c\x80\x0e\x00\x80" /* more transform: encryption = AES-CBC, key length 128 */ \
     "\x03\x00\x00\x08\x01\x00\x00\x03"        /* more transform: encryption = 3DES */ \
     "\x03\x00\x00\x08\x01\x00\x00\x02"        /* more transform: encryption = DES */ \
     "\x03\x00\x00\x08\x02\x00\x00\x05"        /* more transform: PRF = HMAC-SHA2-256 */ \
     "\x03\x00\x00\x08\x02\x00\x00\x06"        /* more transform: PRF = HMAC-SHA2-384 */ \
     "\x03\x00\x00\x08\x02\x00\x00\x07"        /* more transform: PRF = HMAC-SHA2-512 */ \
     "\x03\x00\x00\x08\x02\x00\x00\x02"        /* more transform: PRF = HMAC-SHA1 */ \
     "\x03\x00\x00\x08\x02\x00\x00\x01"        /* more transform: PRF = HMAC-MD5 */ \
     "\x03\x00\x00\x08\x03\x00\x00\x0c"        /* more transform: integrity = HMAC-SHA2-256-128 */ \
     "\x03\x00\x00\x08\x03\x00\x00\x0d"        /* more transform: integrity = HMAC-SHA2-384-192 */ \
     "\x03\x00\x00\x08\x03\x00\x00\x0e"        /* more transform: integrity = HMAC-SHA2-512-256 */ \
     "\x03\x00\x00\x08\x03\x00\x00\x02"        /* more transform: integrity = HMAC-SHA1-96 */ \
     "\x03\x00\x00\x08\x03\x00\x00\x01"        /* more transform: integrity = HMAC-MD5-96 */ \
     "\x03\x00\x00\x08\x04\x00\x00\x0e"        /* more transform: DH = modp2048 */ \
     "\x03\x00\x00\x08\x04\x00\x00\x13"        /* more transform: DH = ecp256 */ \
     "\x03\x00\x00\x08\x04\x00\x00\x14"        /* more transform: DH = ecp384 */ \
     "\x03\x00\x00\x08\x04\x00\x00\x05"        /* more transform: DH = modp1536 */ \
     "\x00\x00\x00\x08\x04\x00\x00\x02"        /* last transform: DH = modp1024 */ \
     "\x00\x00\x00\x50"                        /* proposal 2: the last one, length = 80 */ \
     "\x02\x01\x00\x08"                        /* proposal #2, protocol = IKE, SPI size 0, 8 transforms */ \
     "\x03\x00\x00\x0c\x01\x00\x00\x14\x80\x0e\x01\x00" /* more transform: encryption = AES-GCM-16, key length 256 */ \
     "\x03\x00\x00\x0c\x01\x00\x00\x14\x80\x0e\x00\x80" /* more transform: encryption = AES-GCM-16, key length 128 */ \
     "\x03\x00\x00\x08\x02\x00\x00\x05"        /* more transform: PRF = HMAC-SHA2-256 */ \
     "\x03\x00\x00\x08\x02\x00\x00\x06"        /* more transform: PRF = HMAC-SHA2-384 */ \
     "\x03\x00\x00\x08\x02\x00\x00\x07"        /* more transform: PRF = HMAC-SHA2-512 */ \
     "\x03\x00\x00\x08\x04\x00\x00\x0e"        /* more transform: DH = modp2048 */ \
     "\x03\x00\x00\x08\x04\x00\x00\x13"        /* more transform: DH = ecp256 */ \
     "\x00\x00\x00\x08\x04\x00\x00\x14"        /* last transform: DH = ecp384 */

#define ISAKMP_V2_NONCE \
     "\x00\x00\x00\x18"                        /* nonce: next payload = none, length = 24 */ \
     "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00" /* nonce value, first 16 of 20 bytes */ \
     "\x00\x00\x00\x00"                        /* nonce value, last 4 bytes */

#define ISAKMP_V2_KE_MODP2048 \
     "\x28\x00\x01\x08"                        /* key exchange: next payload = nonce, length = 264 */ \
     "\x00\x0e\x00\x00"                        /* DH group 14 (modp2048), reserved */ \
     "\xf5\xfe\x44\xd8\xba\xe3\x22\x83\xb3\x8f\x83\xea\x69\x80\xd2\x03" /* public value, first 16 of 256 bytes */ \
     "\xb6\x94\xa5\xda\xd0\xdc\xe5\x6c\x2c\x72\x0e\x0a\xf2\x71\x58\x0d" /* public value, continued */ \
     "\x15\x9b\x67\x32\xfb\x88\xae\xe8\xbf\x77\x2d\x0c\xe9\xd3\xc1\x70" /* public value, continued */ \
     "\x25\xcf\x2b\xe8\x26\x45\x0f\x82\x3d\x03\x0a\x7e\x5e\x56\xcc\x63" /* public value, continued */ \
     "\xf2\xe2\x62\x5a\xf5\x62\x2b\x20\x4a\x18\x3b\xe1\xa4\xd4\xcd\x24" /* public value, continued */ \
     "\x55\x3f\x1e\x19\x38\xee\x5d\xc2\xc7\x70\xa1\x5b\x85\x44\xc0\x0d" /* public value, continued */ \
     "\xf4\xe4\x7e\xb1\xe0\xd0\xb2\xb5\x2b\x87\x95\x5f\x57\x45\x84\xdf" /* public value, continued */ \
     "\x5e\xe2\xd6\x80\x8d\xf1\xc6\x93\x4a\xdb\x8e\x5c\xc8\x39\xa7\x4a" /* public value, continued */ \
     "\xa5\x29\x70\x94\x52\x41\x1a\xf4\x72\x1a\x6e\xb2\x30\x19\x47\xe5" /* public value, continued */ \
     "\x00\x0b\x11\x0a\xce\x86\x83\x9a\x9e\x3d\x56\x1a\x0f\xdc\x1f\x64" /* public value, continued */ \
     "\x45\xda\x6e\xe6\xc3\xfe\x4c\x8f\x6c\x2a\x61\xdb\xaa\x74\x06\x8d" /* public value, continued */ \
     "\xa4\x96\xf0\x1b\xf4\x8b\xba\x19\x64\xd9\x8e\x0d\x48\x37\x96\x9e" /* public value, continued */ \
     "\x8b\xed\x38\xf9\x18\xb8\x74\x24\x17\x26\xba\xc9\x69\xad\xbd\x36" /* public value, continued */ \
     "\x65\x5f\xf3\x30\x65\x03\x25\x3d\x6c\xf9\x74\x4d\xd9\x00\x18\xac" /* public value, continued */ \
     "\x4c\xa5\x79\xa0\xa1\xfe\x1c\x86\x4a\xad\x33\x26\xb0\x8d\x2d\xde" /* public value, continued */ \
     "\xf2\x91\xb2\xf7\x93\x53\xfb\x9e\x46\xc3\x75\xd6\x0d\xfe\x68\x84" /* public value, last 16 of 256 bytes */

#define ISAKMP_V2_KE_ECP256 \
     "\x28\x00\x00\x48"                        /* key exchange: next payload = nonce, length = 72 */ \
     "\x00\x13\x00\x00"                        /* DH group 19 (ecp256), reserved */ \
     "\xda\xd0\xb6\x53\x94\x22\x1c\xf9\xb0\x51\xe1\xfe\xca\x57\x87\xd0" /* public value, first 16 of 64 bytes */ \
     "\x98\xdf\xe6\x37\xfc\x90\xb9\xef\x94\x5d\x0c\x37\x72\x58\x11\x80" /* public value, continued */ \
     "\x52\x71\xa0\x46\x1c\xdb\x82\x52\xd6\x1f\x1c\x45\x6f\xa3\xe5\x9a" /* public value, continued */ \
     "\xb1\xf4\x5b\x33\xac\xcf\x5f\x58\x38\x9e\x05\x77\xb8\x99\x0b\xb3" /* public value, last 16 of 64 bytes */

#define ISAKMP_V2_KE_ECP384 \
     "\x28\x00\x00\x68"                        /* key exchange: next payload = nonce, length = 104 */ \
     "\x00\x14\x00\x00"                        /* DH group 20 (ecp384), reserved */ \
     "\x66\x78\x42\xd7\xd1\x80\xac\x2c\xde\x6f\x74\xf3\x75\x51\xf5\x57" /* public value, first 16 of 96 bytes */ \
     "\x55\xc7\x64\x5c\x20\xef\x73\xe3\x16\x34\xfe\x72\xb4\xc5\x5e\xe6" /* public value, continued */ \
     "\xde\x3a\xc8\x08\xac\xb4\xbd\xb4\xc8\x87\x32\xae\xe9\x5f\x41\xaa" /* public value, continued */ \
     "\x94\x82\xed\x1f\xc0\xee\xb9\xca\xfc\x49\x84\x62\x5c\xcf\xc2\x3f" /* public value, continued */ \
     "\x65\x03\x21\x49\xe0\xe1\x44\xad\xa0\x24\x18\x15\x35\xa0\xf3\x8e" /* public value, continued */ \
     "\xeb\x9f\xcf\xf3\xc2\xc9\x47\xda\xe6\x9b\x4c\x63\x45\x73\xa8\x1c" /* public value, last 16 of 96 bytes */

#define ISAKMP_V2_KE_MODP1536 \
     "\x28\x00\x00\xc8"                        /* key exchange: next payload = nonce, length = 200 */ \
     "\x00\x05\x00\x00"                        /* DH group 5 (modp1536), reserved */ \
     "\x1f\x8e\xdb\x1e\x9e\xc9\x69\x99\x7d\xe7\x30\x53\x2c\xfa\x07\xab" /* public value, first 16 of 192 bytes */ \
     "\x4f\xd3\xe6\x75\x85\x66\xf6\xce\xdb\x8c\xaf\x6d\x2d\xc5\x12\xd4" /* public value, continued */ \
     "\x1f\xa3\x82\x77\xe0\x23\xa1\xb3\xa8\xd1\xb9\x45\x1d\xc2\x60\xb9" /* public value, continued */ \
     "\xfb\xf3\x79\x21\xd5\x13\xac\x16\x3f\x32\xb1\xc8\x7b\xf4\x74\x25" /* public value, continued */ \
     "\x4c\x56\xfd\x39\xb8\x69\x81\x14\x43\x18\x4c\xdf\xf3\xdf\xf8\xdd" /* public value, continued */ \
     "\xed\xe2\xad\x1d\x4d\x19\x06\xc7\xdc\x75\xf0\x1b\x70\xf4\xff\x8e" /* public value, continued */ \
     "\x2b\x8f\x3e\x54\x2a\x7e\x8b\x78\xd1\x8e\x36\xb4\xf1\x59\x03\xde" /* public value, continued */ \
     "\xfd\x43\x33\xbc\x84\xf7\x68\xc4\x92\x68\xd6\x74\x1d\xcf\xf2\x01" /* public value, continued */ \
     "\xe9\x92\xa9\xe4\xe0\x44\xb0\xf4\x52\xa5\x9d\x30\x11\x74\x6c\x59" /* public value, continued */ \
     "\x8e\x14\x00\x22\x58\x07\xa6\xce\x6d\x02\xab\xbf\x73\x52\xc9\x83" /* public value, continued */ \
     "\x4c\x3e\x63\x2a\x90\x2b\xe0\x82\x25\x83\x39\x2e\xc0\xc7\x6a\x65" /* public value, continued */ \
     "\xb9\x51\x28\x20\xff\xf9\xee\xfc\xf7\xb8\x9a\x8c\x1e\xc5\x59\xcb" /* public value, last 16 of 192 bytes */

#define ISAKMP_V2_KE_MODP1024 \
     "\x28\x00\x00\x88"                        /* key exchange: next payload = nonce, length = 136 */ \
     "\x00\x02\x00\x00"                        /* DH group 2 (modp1024), reserved */ \
     "\x46\x2c\xb3\xe4\x60\x29\x0e\x83\x66\xed\x3e\x80\x8e\x7f\xd9\x10" /* public value, first 16 of 128 bytes */ \
     "\x75\xd0\x85\x09\x1d\xae\xdf\xa3\xa8\xc9\xa7\xe8\x6f\x4c\x53\x0a" /* public value, continued */ \
     "\x60\xf2\xa7\x2c\x5f\x6d\x92\xe8\x98\xa1\x5b\x11\x96\xdc\x54\x28" /* public value, continued */ \
     "\x4f\x06\x5f\x4b\xaa\x6d\x69\xb3\xc7\x38\xf2\xff\x3f\x64\x7c\xee" /* public value, continued */ \
     "\xd6\x6e\xff\x56\x56\x88\x57\xc2\x8c\xdd\x9a\x1b\xbf\xe2\x53\x25" /* public value, continued */ \
     "\x80\xf4\x9e\x83\x5e\x6c\x4e\xb5\x4e\x28\xd1\x0c\x12\xab\x8d\xd6" /* public value, continued */ \
     "\xec\x6b\x43\xdc\x38\x08\x7d\xd5\xdf\xbf\x63\x0d\xae\x93\x23\xba" /* public value, continued */ \
     "\x05\x4d\xfb\x9a\x48\x1f\xdf\x57\x2b\x57\x39\x23\x9e\x0b\x53\x3b" /* public value, last 16 of 128 bytes */

#define ISAKMP_V2_REQUEST_MODP2048 \
     "\x00\x00\x00\x00\x00\x00\x00\x00"        /* initiator SPI (stamped per probe) */ \
     "\x00\x00\x00\x00\x00\x00\x00\x00"        /* responder SPI: zero */ \
     "\x21"                                    /* next payload = SA */ \
     "\x20"                                    /* version 2.0 */ \
     "\x22"                                    /* exchange = IKE_SA_INIT */ \
     "\x08"                                    /* flags = initiator */ \
     "\x00\x00\x00\x00"                        /* message id = 0 */ \
     "\x00\x00\x02\x38"                        /* length = 568, the whole message */ \
     ISAKMP_V2_SA \
     ISAKMP_V2_KE_MODP2048 \
     ISAKMP_V2_NONCE

#define ISAKMP_V2_REQUEST_ECP256 \
     "\x00\x00\x00\x00\x00\x00\x00\x00"        /* initiator SPI (stamped per probe) */ \
     "\x00\x00\x00\x00\x00\x00\x00\x00"        /* responder SPI: zero */ \
     "\x21"                                    /* next payload = SA */ \
     "\x20"                                    /* version 2.0 */ \
     "\x22"                                    /* exchange = IKE_SA_INIT */ \
     "\x08"                                    /* flags = initiator */ \
     "\x00\x00\x00\x00"                        /* message id = 0 */ \
     "\x00\x00\x01\x78"                        /* length = 376, the whole message */ \
     ISAKMP_V2_SA \
     ISAKMP_V2_KE_ECP256 \
     ISAKMP_V2_NONCE

#define ISAKMP_V2_REQUEST_ECP384 \
     "\x00\x00\x00\x00\x00\x00\x00\x00"        /* initiator SPI (stamped per probe) */ \
     "\x00\x00\x00\x00\x00\x00\x00\x00"        /* responder SPI: zero */ \
     "\x21"                                    /* next payload = SA */ \
     "\x20"                                    /* version 2.0 */ \
     "\x22"                                    /* exchange = IKE_SA_INIT */ \
     "\x08"                                    /* flags = initiator */ \
     "\x00\x00\x00\x00"                        /* message id = 0 */ \
     "\x00\x00\x01\x98"                        /* length = 408, the whole message */ \
     ISAKMP_V2_SA \
     ISAKMP_V2_KE_ECP384 \
     ISAKMP_V2_NONCE

#define ISAKMP_V2_REQUEST_MODP1536 \
     "\x00\x00\x00\x00\x00\x00\x00\x00"        /* initiator SPI (stamped per probe) */ \
     "\x00\x00\x00\x00\x00\x00\x00\x00"        /* responder SPI: zero */ \
     "\x21"                                    /* next payload = SA */ \
     "\x20"                                    /* version 2.0 */ \
     "\x22"                                    /* exchange = IKE_SA_INIT */ \
     "\x08"                                    /* flags = initiator */ \
     "\x00\x00\x00\x00"                        /* message id = 0 */ \
     "\x00\x00\x01\xf8"                        /* length = 504, the whole message */ \
     ISAKMP_V2_SA \
     ISAKMP_V2_KE_MODP1536 \
     ISAKMP_V2_NONCE

#define ISAKMP_V2_REQUEST_MODP1024 \
     "\x00\x00\x00\x00\x00\x00\x00\x00"        /* initiator SPI (stamped per probe) */ \
     "\x00\x00\x00\x00\x00\x00\x00\x00"        /* responder SPI: zero */ \
     "\x21"                                    /* next payload = SA */ \
     "\x20"                                    /* version 2.0 */ \
     "\x22"                                    /* exchange = IKE_SA_INIT */ \
     "\x08"                                    /* flags = initiator */ \
     "\x00\x00\x00\x00"                        /* message id = 0 */ \
     "\x00\x00\x01\xb8"                        /* length = 440, the whole message */ \
     ISAKMP_V2_SA \
     ISAKMP_V2_KE_MODP1024 \
     ISAKMP_V2_NONCE

/* The key exchange group of each request, in the order of the table
 * below; the follow-up starts with the first.
 */
static const unsigned isakmp_v2_groups[ISAKMP_V2_REQUESTS] = {14, 19, 20, 5, 2};

/* IKEv2 requests, sent as a follow-up to a host that answered the IKEv1
 * request with a Notify. A live gateway answers with its own SA or a
 * Notify; INVALID_KE_PAYLOAD names the group it wants the request in,
 * which is what the requests after the first are for. The initiator SPI
 * is the probe's cookie; a reply echoes it. */
struct PayloadUDP_Default hard_coded_isakmp_v2_payloads[ISAKMP_V2_REQUESTS][3] = {
    {{500, 65536, 568, 0, isakmp_set_cookie,
         ISAKMP_V2_REQUEST_MODP2048},
        {4500, 65536, 572, 0, isakmp_nat_set_cookie,
         "\x00\x00\x00\x00"               /* non-ESP marker */
         ISAKMP_V2_REQUEST_MODP2048},
        {0, 0, 0, 0, 0}},
    {{500, 65536, 376, 0, isakmp_set_cookie,
         ISAKMP_V2_REQUEST_ECP256},
        {4500, 65536, 380, 0, isakmp_nat_set_cookie,
         "\x00\x00\x00\x00"               /* non-ESP marker */
         ISAKMP_V2_REQUEST_ECP256},
        {0, 0, 0, 0, 0}},
    {{500, 65536, 408, 0, isakmp_set_cookie,
         ISAKMP_V2_REQUEST_ECP384},
        {4500, 65536, 412, 0, isakmp_nat_set_cookie,
         "\x00\x00\x00\x00"               /* non-ESP marker */
         ISAKMP_V2_REQUEST_ECP384},
        {0, 0, 0, 0, 0}},
    {{500, 65536, 504, 0, isakmp_set_cookie,
         ISAKMP_V2_REQUEST_MODP1536},
        {4500, 65536, 508, 0, isakmp_nat_set_cookie,
         "\x00\x00\x00\x00"               /* non-ESP marker */
         ISAKMP_V2_REQUEST_MODP1536},
        {0, 0, 0, 0, 0}},
    {{500, 65536, 440, 0, isakmp_set_cookie,
         ISAKMP_V2_REQUEST_MODP1024},
        {4500, 65536, 444, 0, isakmp_nat_set_cookie,
         "\x00\x00\x00\x00"               /* non-ESP marker */
         ISAKMP_V2_REQUEST_MODP1024},
        {0, 0, 0, 0, 0}}};

/***************************************************************************
 * Calculate the partial checksum of the payload. This allows us to simply
 * add this to the checksum when transmitting instead of recalculating
 * everything.
 ***************************************************************************/
static unsigned partial_checksum(const unsigned char *px, size_t icmp_length) {
  uint64_t xsum = 0;
  size_t i;

  for (i = 0; i < (icmp_length - 1); i += 2) {
    xsum += px[i] << 8 | px[i + 1];
  }

  xsum -= (icmp_length & 1) *
          px[i - 1]; /* yea I know going off end of packet is bad so sue me */
  xsum = (xsum & 0xFFFF) + (xsum >> 16);
  xsum = (xsum & 0xFFFF) + (xsum >> 16);
  xsum = (xsum & 0xFFFF) + (xsum >> 16);

  return (unsigned)xsum;
}

/***************************************************************************
 * If we have the port, return the payload
 ***************************************************************************/
bool payloads_udp_lookup(const struct PayloadsUDP *payloads, unsigned port,
                         const unsigned char **px, size_t *length,
                         unsigned *source_port, uint64_t *xsum,
                         SET_COOKIE *set_cookie) {

  size_t i;
  if (payloads == NULL) {
    return false;
  }

  port &= 0xFFFF;

  for (i = 0; i < payloads->count; i++) {
    if (payloads->list[i]->port == port) {
      *px = payloads->list[i]->buf;
      *length = payloads->list[i]->length;
      if (xsum != NULL) {
        *source_port = payloads->list[i]->source_port;
      }
      if (xsum != NULL) {
        *xsum = payloads->list[i]->xsum;
      }
      *set_cookie = payloads->list[i]->set_cookie;
      return true;
    }
  }
  return false;
}

/***************************************************************************
 ***************************************************************************/
void payloads_udp_destroy(struct PayloadsUDP *payloads) {
  if (payloads == NULL) {
    return;
  }

  if (payloads->list) {
    size_t i;
    for (i = 0; i < payloads->count; i++) {
      free(payloads->list[i]);
    }
    free(payloads->list);
  }
  free(payloads);
}

/***************************************************************************
 * We read lots of UDP payloads from the files. However, we probably
 * aren't using most, or even any, of them. Therefore, we use this
 * function to remove the ones we won't be using. This makes lookups
 * faster, ideally looking up only zero or one rather than twenty.
 ***************************************************************************/
void payloads_udp_trim(struct PayloadsUDP *payloads,
                       const struct MassIP *targets) {

  size_t i;
  struct PayloadUDP_Item **list2;
  size_t count2 = 0;

  /* Create a new list */
  list2 = REALLOCARRAY(0, payloads->max, sizeof(list2[0]));

  /* Add to the new list any used ports */
  for (i = 0; i < payloads->count; i++) {
    unsigned found;

    found = massip_has_port(targets, payloads->list[i]->port + Templ_UDP);
    if (found) {
      list2[count2++] = payloads->list[i];
    } else {
      free(payloads->list[i]);
    }
    // payloads->list[i] = 0;
  }

  /* Replace the old list */
  free(payloads->list);
  payloads->list = list2;
  payloads->count = count2;
}

void payloads_oproto_trim(struct PayloadsUDP *payloads,
                          const struct MassIP *targets) {
  size_t i;
  struct PayloadUDP_Item **list2;
  size_t count2 = 0;

  /* Create a new list */
  list2 = REALLOCARRAY(0, payloads->max, sizeof(list2[0]));

  /* Add to the new list any used ports */
  for (i = 0; i < payloads->count; i++) {
    unsigned found;

    found = massip_has_port(targets, payloads->list[i]->port + Templ_Oproto);
    if (found) {
      list2[count2++] = payloads->list[i];
    } else {
      free(payloads->list[i]);
    }
  }

  /* Replace the old list */
  free(payloads->list);
  payloads->list = list2;
  payloads->count = count2;
}

/***************************************************************************
 * remove leading/trailing whitespace
 ***************************************************************************/
static void trim(char *line, size_t sizeof_line) {
  if (sizeof_line > strlen(line)) {
    sizeof_line = strlen(line);
  }

  while (isspace(*line & 0xFF)) {
    memmove(line, line + 1, sizeof_line);
    sizeof_line--;
  }

  while (sizeof_line != 0 && (isspace(line[sizeof_line - 1] & 0xFF))) {
    line[--sizeof_line] = '\0';
  }
}

/***************************************************************************
 ***************************************************************************/
static int is_comment(const char *line) {
  if (line[0] == '#' || line[0] == '/' || line[0] == ';')
    return 1;
  else
    return 0;
}

/***************************************************************************
 ***************************************************************************/
static void append_byte(unsigned char *buf, size_t *buf_length, size_t buf_max,
                        unsigned c) {
  if (*buf_length < buf_max)
    buf[(*buf_length)++] = (unsigned char)c;
}

/***************************************************************************
 ***************************************************************************/
static int isodigit(int c) {
  if ('0' <= c && c <= '7')
    return 1;
  else
    return 0;
}

/***************************************************************************
 ***************************************************************************/
static unsigned hexval(unsigned c) {
  if ('0' <= c && c <= '9')
    return c - '0';
  if ('a' <= c && c <= 'f')
    return c - 'a' + 10;
  if ('A' <= c && c <= 'F')
    return c - 'A' + 10;
  return 0;
}

/***************************************************************************
 ***************************************************************************/
static const char *parse_c_string(unsigned char *buf, size_t *buf_length,
                                  size_t buf_max, const char *line) {
  size_t offset;

  if (*line != '\"')
    return line;
  else
    offset = 1;

  while (line[offset] && line[offset] != '\"') {
    if (line[offset] == '\\') {
      offset++;
      switch (line[offset]) {
      case '0':
      case '1':
      case '2':
      case '3':
      case '4':
      case '5':
      case '6':
      case '7':
      case '8':
      case '9': {
        unsigned val = 0;
        if (isodigit(line[offset]))
          val = val * 8 + hexval(line[offset++]);
        if (isodigit(line[offset]))
          val = val * 8 + hexval(line[offset++]);
        if (isodigit(line[offset]))
          val = val * 8 + hexval(line[offset++]);
        append_byte(buf, buf_length, buf_max, val);
      }
        continue;
      case 'x':
        offset++;
        {
          unsigned val = 0;
          if (isxdigit((int)line[offset]))
            val = val * 16 + hexval(line[offset++]);
          if (isxdigit((int)line[offset]))
            val = val * 16 + hexval(line[offset++]);
          append_byte(buf, buf_length, buf_max, val);
        }
        continue;
      case 'a':
        append_byte(buf, buf_length, buf_max, '\a');
        break;
      case 'b':
        append_byte(buf, buf_length, buf_max, '\b');
        break;
      case 'f':
        append_byte(buf, buf_length, buf_max, '\f');
        break;
      case 'n':
        append_byte(buf, buf_length, buf_max, '\n');
        break;
      case 'r':
        append_byte(buf, buf_length, buf_max, '\r');
        break;
      case 't':
        append_byte(buf, buf_length, buf_max, '\t');
        break;
      case 'v':
        append_byte(buf, buf_length, buf_max, '\v');
        break;
      default:
      case '\\':
        append_byte(buf, buf_length, buf_max, line[offset]);
        break;
      }
    } else
      append_byte(buf, buf_length, buf_max, line[offset]);

    offset++;
  }

  if (line[offset] == '\"')
    offset++;

  return line + offset;
}

/***************************************************************************
 ***************************************************************************/
static char *get_next_line(FILE *fp, unsigned *line_number, char *line,
                           size_t sizeof_line) {

  if (line[0] != '\0')
    return line;

  for (;;) {
    char *p;

    p = fgets(line, (unsigned)sizeof_line, fp);
    if (p == NULL) {
      line[0] = '\0';
      return NULL;
    }
    (*line_number)++;

    trim(line, sizeof_line);
    if (is_comment(line))
      continue;
    if (line[0] == '\0')
      continue;

    return line;
  }
}

/***************************************************************************
 * Adds a payloads template for the indicated datagram protocol, which
 * is UDP or Oproto ("other IP protocol").
 ***************************************************************************/
static unsigned payloads_datagram_add(struct PayloadsUDP *payloads,
                                      const unsigned char *buf, size_t length,
                                      struct RangeList *ports,
                                      unsigned source_port,
                                      SET_COOKIE set_cookie) {

  struct PayloadUDP_Item *p;
  uint64_t port_count = rangelist_count(ports);
  unsigned count = 0;
  uint64_t i;

  for (i = 0; i < port_count; i++) {
    /* grow the list if we need to */
    if (payloads->count + 1 > payloads->max) {
      size_t new_max = payloads->max * 2 + 1;
      payloads->list =
          REALLOCARRAY(payloads->list, new_max, sizeof(payloads->list[0]));
      payloads->max = new_max;
    }

    /* allocate space for this record */
    p = MALLOC(offsetof(struct PayloadUDP_Item, buf) + length);
    p->port = rangelist_pick(ports, i);
    p->source_port = source_port;
    p->length = length;
    memcpy(p->buf, buf, length);
    p->xsum = partial_checksum(buf, length);
    p->set_cookie = set_cookie;

    /* insert in sorted order */
    {
      size_t j;
      bool is_add = true;

      for (j = 0; j < payloads->count; j++) {
        if (p->port <= payloads->list[j]->port) {
          break;
        }
      }

      if (j < payloads->count) {
        if (p->port == payloads->list[j]->port) {
          free(payloads->list[j]);
          is_add = false;
        } else {
          memmove(payloads->list + j + 1, payloads->list + j,
                  (payloads->count - j) * sizeof(payloads->list[0]));
        }
      }
      payloads->list[j] = p;
      if (is_add) {
        count += 1;
        payloads->count += 1;
      }
    }
  }

  return count;
}

/***************************************************************************
 * Called during processing of the "--pcap-payloads <filename>" directive.
 * This is the well-known 'pcap' file format. This code strips off the
 * headers of the packets then preserves just the payload portion
 * and port number.
 ***************************************************************************/
void payloads_read_pcap(const char *filename, struct PayloadsUDP *payloads,
                        struct PayloadsUDP *oproto_payloads) {
  struct PcapFile *pcap;
  unsigned count = 0;

  LOG(LEVEL_DEBUG, "payloads:'%s': opening packet capture\n", filename);

  /* open packet-capture */
  pcap = pcapfile_openread(filename);
  if (pcap == NULL) {
    LOG(LEVEL_ERROR, "payloads: can't read from file '%s'\n", filename);
    return;
  }

  /* for all packets in the capture file
   *  - read in packet
   *  - parse packet
   *  - save payload
   */
  for (;;) {
    unsigned x;
    unsigned captured_length;
    unsigned char buf[65536];
    struct PreprocessedInfo parsed;
    struct RangeList ports[1] = {{0}};
    struct Range range[1] = {{0}};

    /*
     * Read the next packet from the capture file
     */
    {
      unsigned time_secs;
      unsigned time_usecs;
      unsigned original_length;

      x = pcapfile_readframe(pcap, &time_secs, &time_usecs, &original_length,
                             &captured_length, buf, (unsigned)sizeof(buf));
    }
    if (!x)
      break;

    /*
     * Parse the packet up to its headers
     */
    x = preprocess_frame(buf, captured_length, 1, &parsed);
    if (!x)
      continue; /* corrupt packet */

    /*
     * Make sure it has UDP
     */
    switch (parsed.found) {
    case FOUND_DNS:
    case FOUND_UDP:
      /*
       * Kludge: mark the port in the format the API wants
       */
      ports->list = range;
      ports->count = 1;
      ports->max = 1;
      range->begin = parsed.port_dst;
      range->end = range->begin;

      /*
       * Now we've completely parsed the record, so add it to our
       * list of payloads
       */
      count += payloads_datagram_add(payloads, buf + parsed.app_offset,
                                     parsed.app_length, ports, 0x10000, 0);
      break;
    case FOUND_OPROTO:
      /*
       * Kludge: mark the port in the format the API wants
       */
      ports->list = range;
      ports->count = 1;
      ports->max = 1;
      range->begin = parsed.ip_protocol;
      range->end = range->begin;

      /*
       * Now we've completely parsed the record, so add it to our
       * list of payloads
       */
      count +=
          payloads_datagram_add(oproto_payloads, buf + parsed.transport_offset,
                                parsed.transport_length, ports, 0x10000, 0);
      break;
    default:
      continue;
    }
  }

  LOG(LEVEL_DEBUG, "payloads:'%s': imported %u unique payloads\n", filename,
      count);
  LOG(LEVEL_DEBUG, "payloads:'%s': closed packet capture\n", filename);
  pcapfile_close(pcap);
}

/***************************************************************************
 * Called during processing of the "--nmap-payloads <filename>" directive.
 ***************************************************************************/
void payloads_udp_readfile(FILE *fp, const char *filename,
                           struct PayloadsUDP *payloads) {

  char line[16384];
  unsigned line_number = 0;

  line[0] = '\0';

  for (;;) {
    unsigned is_error = 0;
    const char *p;
    struct RangeList ports[1] = {{0}};
    unsigned source_port = 0x10000;
    unsigned char buf[1500] = {0};
    size_t buf_length = 0;

    memset(ports, 0, sizeof(ports[0]));

    /* [UDP] */
    if (!get_next_line(fp, &line_number, line, sizeof(line)))
      break;

    if (memcmp(line, "udp", 3) != 0) {
      LOG(LEVEL_ERROR, "%s:%u: syntax error, expected \"udp\".\n", filename,
          line_number);
      return;
    } else {
      memmove(line, line + 3, strlen(line + 3) + 1);
    }
    trim(line, sizeof(line));

    /* [ports] */
    if (!get_next_line(fp, &line_number, line, sizeof(line)))
      break;
    p = rangelist_parse_ports(ports, line, &is_error, 0);
    if (is_error) {
      LOG(LEVEL_ERROR, "%s:%u: syntax error, expected ports\n", filename,
          line_number);
      return;
    }
    memmove(line, p, strlen(p) + 1);
    trim(line, sizeof(line));

    /* [C string] */
    for (;;) {
      trim(line, sizeof(line));
      if (!get_next_line(fp, &line_number, line, sizeof(line)))
        break;
      if (line[0] != '\"')
        break;

      p = parse_c_string(buf, &buf_length, sizeof(buf), line);
      memmove(line, p, strlen(p) + 1);
      trim(line, sizeof(line));
    }

    /* [source] */
    if (memcmp(line, "source", 6) == 0) {
      memmove(line, line + 6, strlen(line + 6) + 1);
      trim(line, sizeof(line));
      if (!isdigit((int)line[0])) {
        LOG(LEVEL_ERROR, "%s:%u: expected source port\n", filename,
            line_number);
        return;
      }
      source_port = (unsigned)strtoul(line, 0, 0);
      line[0] = '\0';
    }

    /* Now we've completely parsed the record, so add it to our
     * list of payloads */
    if (buf_length) {
      payloads_datagram_add(payloads, buf, buf_length, ports, source_port, 0);
    }

    rangelist_remove_all(ports);
  }
}

/***************************************************************************
 ***************************************************************************/
static struct PayloadsUDP *
payloads_create_from(const struct PayloadUDP_Default *hard_coded) {
  size_t i;
  struct PayloadsUDP *payloads;

  payloads = CALLOC(1, sizeof(*payloads));

  /* For popular parts, include some hard-coded default UDP payloads */
  for (i = 0; hard_coded[i].length; i++) {
    // struct Range range;
    struct RangeList list = {0};
    size_t length;

    /* Kludge: create a pseudo-rangelist to hold the one port */
    /*list.list = &range;
    list.count = 1;
    range.begin = hard_coded[i].port;
    range.end = range.begin;*/
    rangelist_add_range(&list, hard_coded[i].port, hard_coded[i].port);

    length = hard_coded[i].length;
    if (length == DEFAULT_LEN)
      length = strlen(hard_coded[i].buf);

    /* Add this to our real payloads. This will get overwritten
     * if the user adds their own with the same port */
    payloads_datagram_add(payloads, (const unsigned char *)hard_coded[i].buf,
                          length, &list, hard_coded[i].source_port,
                          hard_coded[i].set_cookie);

    rangelist_remove_all(&list);
  }
  return payloads;
}

/***************************************************************************
 * (same code as for UDP)
 ***************************************************************************/
struct PayloadsUDP *payloads_oproto_create(void) {
  unsigned i;
  struct PayloadsUDP *payloads;
  struct PayloadUDP_Default *hard_coded = hard_coded_oproto_payloads;

  payloads = CALLOC(1, sizeof(*payloads));

  /* Some hard-coded ones, like GRE */
  for (i = 0; hard_coded[i].length; i++) {
    // struct Range range;
    struct RangeList list = {0};
    size_t length;

    /* Kludge: create a pseudo-rangelist to hold the one port */
    rangelist_add_range(&list, hard_coded[i].port, hard_coded[i].port);

    length = hard_coded[i].length;
    if (length == DEFAULT_LEN)
      length = strlen(hard_coded[i].buf);

    /* Add this to our real payloads. This will get overwritten
     * if the user adds their own with the same port */
    payloads_datagram_add(payloads, (const unsigned char *)hard_coded[i].buf,
                          length, &list, hard_coded[i].source_port,
                          hard_coded[i].set_cookie);

    rangelist_remove_all(&list);
  }
  return payloads;
}

struct PayloadsUDP *payloads_udp_create(void) {
  return payloads_create_from(hard_coded_udp_payloads);
}

/* The payload list of one IKEv2 request, by its number in
 * isakmp_v2_groups, for the follow-up to a refused IKEv1 request. Nothing
 * else belongs in this list: it replaces the payload list of a copy of the
 * packet templates. */
struct PayloadsUDP *payloads_udp_create_isakmp_v2(unsigned request) {
  return payloads_create_from(hard_coded_isakmp_v2_payloads[request]);
}

/* The request whose key exchange payload is in the group, or -1 when none
 * is. */
int isakmp_v2_request_by_group(unsigned group) {
  unsigned i;

  for (i = 0; i < ISAKMP_V2_REQUESTS; i++)
    if (isakmp_v2_groups[i] == group)
      return (int)i;
  return -1;
}

/****************************************************************************
 ****************************************************************************/
int payloads_udp_selftest(void) {
  unsigned char buf[1024];
  size_t buf_length;

  buf_length = 0;
  parse_c_string(buf, &buf_length, sizeof(buf), "\"\\t\\n\\r\\x1f\\123\"");
  if (memcmp(buf, "\t\n\r\x1f\123", 5) != 0)
    return 1;

  /* VPN discovery probes: each port must resolve to a payload whose
   * wire-format internal length fields agree with its actual length —
   * a mismatch is a malformed probe a responder silently drops. */
  {
    struct PayloadsUDP *payloads = payloads_udp_create();
    static const struct {
      unsigned port;
      size_t want_len;
    } vpn[] = {
        {500, 84}, {4500, 88},
    };
    size_t i;
    int err = 0;

    for (i = 0; i < sizeof(vpn) / sizeof(vpn[0]); i++) {
      const unsigned char *px = NULL;
      size_t length = 0;
      unsigned src;
      uint64_t xsum;
      SET_COOKIE setter = NULL;

      if (!payloads_udp_lookup(payloads, vpn[i].port, &px, &length, &src,
                               &xsum, &setter) ||
          px == NULL) {
        LOG(LEVEL_ERROR, "payloads: no UDP probe for port %u\n",
            vpn[i].port);
        err = 1;
        continue;
      }
      if (length != vpn[i].want_len) {
        LOG(LEVEL_ERROR, "payloads: port %u length %zu != %zu\n",
            vpn[i].port, length, vpn[i].want_len);
        err = 1;
        continue;
      }

      /* ISAKMP: the header's length field (bytes 24..27 of the ISAKMP
       * message) is the length of header plus payloads (RFC 2408). The
       * NAT-T datagram is that plus a 4-byte non-ESP marker in front,
       * which is NOT part of the count. */
      if (vpn[i].port == 500 || vpn[i].port == 4500) {
        size_t marker = (vpn[i].port == 4500) ? 4 : 0;
        size_t declared = (size_t)px[marker + 24] << 24 |
                          (size_t)px[marker + 25] << 16 |
                          (size_t)px[marker + 26] << 8 |
                          (size_t)px[marker + 27];
        if (declared != length - marker) {
          LOG(LEVEL_ERROR,
              "payloads: IKE %u length field %zu != %zu ISAKMP bytes\n",
              vpn[i].port, declared, length - marker);
          err = 1;
        }
        /* ... and the payload chain (SA, proposal, transform) must walk
         * to exactly the end: a declared length that disagrees with the
         * bytes in the table sends trailing garbage on the wire. */
        {
          size_t off = marker + 28; /* first payload after the header */
          int hops = 0;
          unsigned more;
          do {
            size_t plen = (size_t)px[off + 2] << 8 | px[off + 3];
            if (plen < 4 || off + plen > length) {
              LOG(LEVEL_ERROR, "payloads: IKE %u payload runs past end\n",
                  vpn[i].port);
              err = 1;
              break;
            }
            more = px[off]; /* next payload type; 0 ends the chain */
            off += plen;
          } while (more != 0 && ++hops < 8);
          if (err == 0 && off != length) {
            LOG(LEVEL_ERROR,
                "payloads: IKE %u payloads end at %zu != %zu bytes\n",
                vpn[i].port, off, length);
            err = 1;
          }
        }
      }
      /* ISAKMP cookie: the scanner passes its 32-bit sequence number,
       * so exercise exactly that. Both halves of the stamped cookie must
       * be nonzero for every sequence number, zero included: IKEv2
       * forbids an all-zero initiator SPI (RFC 7296), and a cookie that
       * started with four zero bytes would come back looking like the
       * NAT-T marker. */
      if (setter != NULL && (vpn[i].port == 500 || vpn[i].port == 4500)) {
        static const uint64_t seqnos[] = {0, 1, 0x11223344ULL, 0xFFFFFFFFULL};
        size_t marker = (vpn[i].port == 4500) ? 4 : 0;
        size_t k;
        unsigned char probe[88];
        memcpy(probe, px, length);
        for (k = 0; k < sizeof(seqnos) / sizeof(seqnos[0]); k++) {
          uint64_t want = isakmp_cookie64(seqnos[k]);
          uint64_t got = 0;
          size_t b;
          int zero_half;
          setter(probe, length, seqnos[k]);
          if (marker && (probe[0] | probe[1] | probe[2] | probe[3]) != 0) {
            LOG(LEVEL_ERROR, "payloads: IKE %u cookie overwrote marker\n",
                vpn[i].port);
            err = 1;
          }
          for (b = 0; b < 8; b++)
            got = got << 8 | probe[marker + b];
          zero_half = (got >> 32) == 0 || (got & 0xFFFFFFFFu) == 0;
          if (got != want || zero_half) {
            LOG(LEVEL_ERROR,
                "payloads: IKE %u cookie %#llx for seqno %#llx\n",
                vpn[i].port, (unsigned long long)got,
                (unsigned long long)seqnos[k]);
            err = 1;
          }
        }
      }
    }
    payloads_udp_destroy(payloads);
    if (err)
      return 1;
  }

  /* The IKEv2 requests, one per key exchange group: the header must say
   * what the datagram is, the payload chain must walk to exactly the end of
   * the message, each proposal must hold the transforms it counts, and the
   * key exchange must be in the group the request is kept for. */
  {
    /* Per request: the length of its message, and of the public value in
     * its key exchange payload. */
    static const struct {
      size_t want_len;
      size_t want_value;
    } v2[] = {
        {568, 256}, {376, 64}, {408, 96}, {504, 192}, {440, 128},
    };
    static const uint64_t seqnos[] = {0, 1, 0x11223344ULL, 0xFFFFFFFFULL};
    unsigned char sa_first[256];
    size_t sa_length = 0;
    size_t i, p;
    int err = 0;

    if (sizeof(v2) / sizeof(v2[0]) != ISAKMP_V2_REQUESTS) {
      LOG(LEVEL_ERROR, "payloads: %zu IKEv2 requests wanted, %d kept\n",
          sizeof(v2) / sizeof(v2[0]), ISAKMP_V2_REQUESTS);
      return 1;
    }

    for (i = 0; i < ISAKMP_V2_REQUESTS; i++) {
      struct PayloadsUDP *payloads = payloads_udp_create_isakmp_v2(i);

      if (payloads->count != 2) {
        LOG(LEVEL_ERROR, "payloads: IKEv2 request %zu holds %zu payloads, "
                         "wanted the two ports\n",
            i, payloads->count);
        err = 1;
      }
      for (p = 0; p < 2; p++) {
        unsigned port = p == 0 ? 500 : 4500;
        const unsigned char *px = NULL;
        size_t length = 0, plen, declared;
        unsigned src;
        uint64_t xsum;
        SET_COOKIE setter = NULL;
        size_t marker, off, end;
        unsigned next, count;
        int is_sa = 0, is_ke = 0, is_nonce = 0;

        if (!payloads_udp_lookup(payloads, port, &px, &length, &src, &xsum,
                                 &setter) ||
            px == NULL || setter == NULL) {
          LOG(LEVEL_ERROR, "payloads: IKEv2 request %zu has no payload for "
                           "port %u\n",
              i, port);
          err = 1;
          continue;
        }
        marker = (port == 4500) ? 4 : 0;
        if (length < marker + 28 || length > 576) {
          LOG(LEVEL_ERROR, "payloads: IKEv2 request %zu on %u is %zu bytes, "
                           "not a message\n",
              i, port, length);
          err = 1;
          continue;
        }
        declared = (size_t)px[marker + 24] << 24 |
                   (size_t)px[marker + 25] << 16 |
                   (size_t)px[marker + 26] << 8 | px[marker + 27];
        if (px[marker + 16] != 33 || px[marker + 17] != 0x20 ||
            px[marker + 18] != 34 || px[marker + 19] != 0x08) {
          LOG(LEVEL_ERROR, "payloads: IKEv2 request %zu on %u is not an "
                           "IKE_SA_INIT request\n",
              i, port);
          err = 1;
          continue;
        }
        /* The length comes from the message itself, so that the one the
         * table declares is checked against it and not against another copy
         * of the same number. The datagram is the message, plus the marker
         * on port 4500, and nothing else. */
        if (declared != v2[i].want_len || length != marker + declared) {
          LOG(LEVEL_ERROR, "payloads: IKEv2 request %zu on %u: length %zu != "
                           "marker %zu + message %zu (wanted %zu)\n",
              i, port, length, marker, declared, v2[i].want_len);
          err = 1;
          continue;
        }

        /* SA, then key exchange, then nonce: each length must bring the
         * walk to the next payload, and the last to the end. */
        off = marker + 28;
        end = marker + declared;
        next = px[marker + 16];
        while (next != 0 && off + 4 <= end) {
          plen = (size_t)px[off + 2] << 8 | px[off + 3];
          if (plen < 4 || off + plen > end) {
            LOG(LEVEL_ERROR, "payloads: IKEv2 request %zu on %u: payload %u "
                             "runs past end\n",
                i, port, next);
            err = 1;
            break;
          }

          /* Inside the SA payload: the proposals back to back, each for
           * IKE with no SPI and holding the transforms it counts. */
          if (next == 33) {
            size_t proposals = 0, at = off + 4;
            while (at < off + plen) {
              size_t psize = (size_t)px[at + 2] << 8 | px[at + 3];
              size_t trans;
              if (psize < 8 || at + psize > off + plen || px[at + 5] != 1 ||
                  px[at + 6] != 0) {
                LOG(LEVEL_ERROR, "payloads: IKEv2 request %zu on %u: "
                                 "proposal %zu is malformed\n",
                    i, port, proposals);
                err = 1;
                break;
              }
              trans = at + 8;
              count = 0;
              while (trans + 8 <= at + psize) {
                size_t tlen = (size_t)px[trans + 2] << 8 | px[trans + 3];
                if (tlen < 8 || trans + tlen > at + psize ||
                    px[trans] != (trans + tlen == at + psize ? 0 : 3)) {
                  LOG(LEVEL_ERROR, "payloads: IKEv2 request %zu on %u: "
                                   "transform %u of proposal %zu is "
                                   "malformed\n",
                      i, port, count, proposals);
                  err = 1;
                  break;
                }
                count++;
                trans += tlen;
              }
              if (count != px[at + 7]) {
                LOG(LEVEL_ERROR, "payloads: IKEv2 request %zu on %u: "
                                 "proposal %zu has %u transforms, says %u\n",
                    i, port, proposals, count, px[at + 7]);
                err = 1;
              }
              at += psize;
              proposals++;
            }
            if (proposals != 2 || at != off + plen) {
              LOG(LEVEL_ERROR, "payloads: IKEv2 request %zu on %u: SA payload "
                               "ends at %zu of %zu, %zu proposals\n",
                  i, port, at - off, plen, proposals);
              err = 1;
            }
            /* The proposals are every request's: the first request's SA
             * payload is the one all the others must carry. */
            if (plen > sizeof(sa_first)) {
              LOG(LEVEL_ERROR, "payloads: IKEv2 SA payload is %zu bytes\n",
                  plen);
              err = 1;
            } else if (i == 0 && p == 0) {
              memcpy(sa_first, px + off, plen);
              sa_length = plen;
            } else if (plen != sa_length ||
                       memcmp(px + off, sa_first, plen) != 0) {
              LOG(LEVEL_ERROR, "payloads: IKEv2 request %zu on %u: SA payload "
                               "differs from the first request's\n",
                  i, port);
              err = 1;
            }
            is_sa = 1;
          } else if (next == 34) {
            /* The key exchange: the group the request is kept for, then a
             * public value as long as the group's. */
            if (plen != 8 + v2[i].want_value ||
                ((size_t)px[off + 4] << 8 | px[off + 5]) !=
                    isakmp_v2_groups[i] ||
                px[off + 6] != 0 || px[off + 7] != 0) {
              LOG(LEVEL_ERROR, "payloads: IKEv2 request %zu on %u: key "
                               "exchange of %zu bytes in group %u, wanted %zu "
                               "in %u\n",
                  i, port, plen - 4,
                  (size_t)px[off + 4] << 8 | px[off + 5], 4 + v2[i].want_value,
                  isakmp_v2_groups[i]);
              err = 1;
            }
            is_ke = 1;
          } else if (next == 40) {
            if (plen != 24) {
              LOG(LEVEL_ERROR, "payloads: IKEv2 request %zu on %u: nonce of "
                               "%zu bytes\n",
                  i, port, plen - 4);
              err = 1;
            }
            is_nonce = 1;
          }
          next = px[off];
          off += plen;
        }
        if (next != 0 || off != end || !is_sa || !is_ke || !is_nonce) {
          LOG(LEVEL_ERROR, "payloads: IKEv2 request %zu on %u: payload chain "
                           "ends at %zu of %zu (SA %d, KE %d, nonce %d)\n",
              i, port, off - marker, end - marker, is_sa, is_ke, is_nonce);
          err = 1;
        }

        /* The SPI is the probe cookie, behind the marker on 4500. */
        {
          unsigned char probe[576];
          size_t k;
          memcpy(probe, px, length);
          for (k = 0; k < sizeof(seqnos) / sizeof(seqnos[0]); k++) {
            uint64_t want = isakmp_cookie64(seqnos[k]);
            uint64_t got = 0;
            size_t b;
            setter(probe, length, seqnos[k]);
            if (marker && (probe[0] | probe[1] | probe[2] | probe[3]) != 0) {
              LOG(LEVEL_ERROR, "payloads: IKEv2 request %zu on %u: SPI "
                               "overwrote marker\n",
                  i, port);
              err = 1;
            }
            for (b = 0; b < 8; b++)
              got = got << 8 | probe[marker + b];
            if (got != want) {
              LOG(LEVEL_ERROR, "payloads: IKEv2 request %zu on %u: SPI "
                               "%#llx for seqno %#llx\n",
                  i, port, (unsigned long long)got,
                  (unsigned long long)seqnos[k]);
              err = 1;
            }
          }
        }
      }
      payloads_udp_destroy(payloads);
    }
    if (err)
      return 1;

    /* The follow-up picks a request by its group: the first is the one for
     * group 14, each group finds its own request and no other. */
    if (isakmp_v2_groups[0] != 14) {
      LOG(LEVEL_ERROR, "payloads: first IKEv2 request is group %u, wanted "
                       "14\n",
          isakmp_v2_groups[0]);
      err = 1;
    }
    for (i = 0; i < ISAKMP_V2_REQUESTS; i++) {
      int found = isakmp_v2_request_by_group(isakmp_v2_groups[i]);

      if (found != (int)i) {
        LOG(LEVEL_ERROR, "payloads: group %u is request %d, wanted %zu\n",
            isakmp_v2_groups[i], found, i);
        err = 1;
      }
    }
    if (isakmp_v2_request_by_group(1) >= 0 ||
        isakmp_v2_request_by_group(0) >= 0) {
      LOG(LEVEL_ERROR, "payloads: a request for a group none of them is in\n");
      err = 1;
    }
    if (err)
      return 1;
  }

  return 0;

  /*
  "OPTIONS sip:carol@chicago.com SIP/2.0\r\n"
  "Via: SIP/2.0/UDP pc33.atlanta.com;branch=z9hG4bKhjhs8ass877\r\n"
  "Max-Forwards: 70\r\n"
  "To: <sip:carol@chicago.com>\r\n"
  "From: Alice <sip:alice@atlanta.com>;tag=1928301774\r\n"
  "Call-ID: a84b4c76e66710\r\n"
  "CSeq: 63104 OPTIONS\r\n"
  "Contact: <sip:alice@pc33.atlanta.com>\r\n"
  "Accept: application/sdp\r\n"
  "Content-Length: 0\r\n"
  */
}
