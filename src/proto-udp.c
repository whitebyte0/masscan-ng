#include "proto-udp.h"
#include "logger.h"
#include "main-dedup.h"
#include "masscan-status.h"
#include "massip-port.h"
#include "output.h"
#include "proto-coap.h"
#include "proto-dns.h"
#include "proto-isakmp.h"
#include "proto-memcached.h"
#include "proto-netbios.h"
#include "proto-ntp.h"
#include "proto-preprocess.h"
#include "proto-snmp.h"
#include "proto-zeroaccess.h"
#include "stack-queue.h"
#include "syn-cookie.h"
#include "templ-payloads.h"
#include "templ-pkt.h"
#include "util-cross.h"
#include "util-malloc.h"

struct UDP_ConnectionTable {
  struct Banner1 *banner1;

  /* For the IKEv2 requests that follow a refused IKEv1 one. The templates
   * are a private copy of the scanner's for each request, the UDP payload
   * list of a copy holding that request alone. The tables keep a second
   * request, and a second resend, from going to a host and port that
   * already got one. Empty unless the scanner runs with --banners and
   * --ikev2-followup. */
  struct stack_t *stack;
  struct TemplateSet *followup_templates[ISAKMP_V2_REQUESTS];
  struct DedupTable *followup_dedup;
  struct DedupTable *retry_dedup;
};

/* The templates for one IKEv2 request: a copy of the scanner's in which
 * the UDP payload list holds that request in place of the IKEv1 ones. */
static struct TemplateSet *
followup_templates_create(const struct TemplateSet *tmplset,
                          unsigned request) {
  struct TemplateSet *copy = CALLOC(1, sizeof(*copy));

  templ_copy(copy, tmplset);
  copy->pkts[Proto_UDP].payloads = payloads_udp_create_isakmp_v2(request);
  return copy;
}

static void followup_templates_destroy(struct TemplateSet *tmplset) {
  payloads_udp_destroy(tmplset->pkts[Proto_UDP].payloads);
  template_packet_cleanup(tmplset);
  free(tmplset);
}

/***************************************************************************
 * Called at startup, by a receive thread, to create a UDP connection
 * table.
 ***************************************************************************/
struct UDP_ConnectionTable *
udpcon_create_table(struct stack_t *stack, const struct TemplateSet *tmplset,
                    int is_ikev2_followup) {
  struct UDP_ConnectionTable *udpcon;

  udpcon = CALLOC(1, sizeof(*udpcon));
  udpcon->banner1 = banner1_create();

  if (is_ikev2_followup) {
    unsigned request;

    udpcon->stack = stack;
    for (request = 0; request < ISAKMP_V2_REQUESTS; request++)
      udpcon->followup_templates[request] =
          followup_templates_create(tmplset, request);
    udpcon->followup_dedup = dedup_create();
  }
  return udpcon;
}

/***************************************************************************
 * Called at shutdown to free up all the memory used by the UDP
 * connection table.
 ***************************************************************************/
void udpcon_destroy_table(struct UDP_ConnectionTable *udpcon) {
  unsigned request;

  if (udpcon == NULL)
    return;
  banner1_destroy(udpcon->banner1);
  udpcon->banner1 = NULL;
  for (request = 0; request < ISAKMP_V2_REQUESTS; request++)
    if (udpcon->followup_templates[request] != NULL)
      followup_templates_destroy(udpcon->followup_templates[request]);
  if (udpcon->followup_dedup != NULL)
    dedup_destroy(udpcon->followup_dedup);
  if (udpcon->retry_dedup != NULL)
    dedup_destroy(udpcon->retry_dedup);
  free(udpcon);
}

void udpcon_init_banner1(struct UDP_ConnectionTable *udpcon) {
  banner1_init(udpcon->banner1);
}

/****************************************************************************
 * When the "--banner" command-line option is selected, this will
 * will take up to 64 bytes of a response and display it. Other UDP
 * protocol parsers may also default to this function when they detect
 * a response is not the protocol they expect. For example, if a response
 * to port 161 obviously isn't ASN.1 formatted, the SNMP parser will
 * call this function instead. In such cases, the protocool identifier will
 * be [unknown] rather than [snmp].
 ****************************************************************************/
unsigned default_udp_parse(struct Banner1 *banner1, struct Output *out,
                           time_t timestamp, const unsigned char *px,
                           size_t length, struct PreprocessedInfo *parsed,
                           uint64_t entropy) {

  ipaddress ip_them = parsed->src_ip;
  unsigned port_them = parsed->port_src;
  UNUSEDPARM(entropy);
  UNUSEDPARM(banner1);

  if (length > 64) {
    length = 64;
  }

  output_report_banner(out, timestamp, &ip_them, 17 /*udp*/, port_them,
                       PROTO_NONE, parsed->ip_ttl, px, length);

  return 0;
}

/***************************************************************************
 * Queues an IKEv2 request to the host that has just answered with a Notify,
 * once per host and port: the request itself after an IKEv1 one, and after
 * an IKEv2 INVALID_KE_PAYLOAD named a group, the request in that group,
 * once more. This thread does not send the request itself: it is forged
 * here and handed to the transmit thread, which sends it within the scan's
 * rate. It goes back along the reply's own address tuple with that tuple's
 * sequence number, so its reply passes the same cookie check as the first
 * one did.
 ***************************************************************************/
static void udp_followup_isakmp_v2(struct UDP_ConnectionTable *udpcon,
                                   const struct PreprocessedInfo *parsed,
                                   uint64_t entropy,
                                   const struct IsakmpFollowup *followup) {
  ipaddress ip_them = parsed->src_ip;
  ipaddress ip_me = parsed->dst_ip;
  unsigned port_them = parsed->port_src | Templ_UDP;
  unsigned port_me = parsed->port_dst;
  struct DedupTable *dedup = udpcon->followup_dedup;
  struct TemplateSet *templates;
  unsigned seqno;
  struct PacketBufferTransmit *request;
  size_t length = 0;
  int which = 0;

  /* A named group decides the request. None is sent when no request is in
   * that group, nor when it is the group of the request just sent. The
   * resend would be taken for that request in the first table, so it has a
   * table of its own, created here: most scans never see that Notify. */
  if (followup->group != 0) {
    which = isakmp_v2_request_by_group(followup->group);
    if (which <= 0)
      return;
    if (udpcon->retry_dedup == NULL)
      udpcon->retry_dedup = dedup_create();
    dedup = udpcon->retry_dedup;
  }
  if (dedup_is_duplicate(dedup, &ip_them, parsed->port_src, &ip_me, port_me))
    return;
  templates = udpcon->followup_templates[which];

  seqno = (unsigned)syn_cookie(&ip_them, port_them, &ip_me, port_me, entropy);
  request = stack_get_transmit_packetbuffer(udpcon->stack);
  if (parsed->ip_version == 6) {
    template_set_target_ipv6(templates, &ip_them.ipv6, port_them,
                             &ip_me.ipv6, port_me, seqno, request->px,
                             sizeof(request->px), &length);
  } else {
    template_set_target_ipv4(templates, &ip_them.ipv4, port_them,
                             &ip_me.ipv4, port_me, seqno, request->px,
                             sizeof(request->px), &length);
  }
  request->length = length;
  stack_transmit_packetbuffer(udpcon->stack, request);
}

/****************************************************************************
 ****************************************************************************/
void handle_udp(struct UDP_ConnectionTable *udpcon, struct Output *out,
                time_t timestamp, const unsigned char *px, size_t length,
                struct PreprocessedInfo *parsed, uint64_t entropy) {

  ipaddress ip_them = parsed->src_ip;
  unsigned port_them = parsed->port_src;
  struct Banner1 *banner1 = NULL;
  unsigned status = 0;
  struct IsakmpFollowup followup = {0, 0};

  if (udpcon != NULL) {
    banner1 = udpcon->banner1;
  }

  switch (port_them) {
  case 53: /* DNS - Domain Name System (amplifier) */
    status = handle_dns(banner1, out, timestamp, px, length, parsed, entropy);
    break;
  case 123: /* NTP - Network Time Protocol (amplifier) */
    status = ntp_handle_response(banner1, out, timestamp, px, length, parsed,
                                 entropy);
    break;
  case 137: /* NetBIOS (amplifier) */
    status =
        handle_nbtstat(banner1, out, timestamp, px, length, parsed, entropy);
    break;
  case 161: /* SNMP - Simple Network Managment Protocol (amplifier) */
    status = handle_snmp(banner1, out, timestamp, px, length, parsed, entropy);
    break;
  case 5683:
    status =
        coap_handle_response(banner1, out, timestamp, px + parsed->app_offset,
                             parsed->app_length, parsed, entropy);
    break;
  case 11211: /* memcached (amplifier) */
    px += parsed->app_offset;
    length = parsed->app_length;
    status = memcached_udp_parse(banner1, out, timestamp, px, length, parsed,
                                 entropy);
    break;
  case 16464:
  case 16465:
  case 16470:
  case 16471:
    status =
        handle_zeroaccess(banner1, out, timestamp, px, length, parsed, entropy);
    break;
  case 500: /* ISAKMP / IKE */
  case 4500: /* ISAKMP / IKE over NAT traversal */
    px += parsed->app_offset;
    length = parsed->app_length;
    status = isakmp_handle_response(banner1, out, timestamp, px, length,
                                    parsed, entropy, &followup);
    break;
  default:
    px += parsed->app_offset;
    length = parsed->app_length;
    status =
        default_udp_parse(banner1, out, timestamp, px, length, parsed, entropy);
    break;
  }

  if (status == 0) {
    output_report_status(out, timestamp, PortStatus_Open, &ip_them,
                         17 /* ip proto = udp */, port_them, 0, 0,
                         parsed->mac_src);
  }

  /* The reply itself is on record; now ask the IKEv2 question. */
  if (followup.request && udpcon != NULL && udpcon->stack != NULL)
    udp_followup_isakmp_v2(udpcon, parsed, entropy, &followup);
}

/* For the self-test: the transmit queue must hold exactly count IKEv2
 * requests, in the key exchange groups listed, and nothing more. Each
 * buffer goes back to the free list. Returns 1 on a mismatch. */
static int queued_requests(struct stack_t *stack, size_t offset_app,
                           const unsigned *groups, size_t count,
                           const char *what) {
  size_t i;
  int err = 0;

  if ((size_t)rte_ring_count(stack->transmit_queue) != count) {
    LOG(LEVEL_ERROR, "udp: selftest: %s: %u requests queued, wanted %zu\n",
        what, rte_ring_count(stack->transmit_queue), count);
    err = 1;
  }
  for (i = 0; i < count; i++) {
    struct PacketBufferTransmit *packet = NULL;
    /* The message sits behind the 4-byte marker of port 4500: its header's
     * first payload field, then the chain after the 28-byte header. */
    size_t at = offset_app + 4 + 28;
    unsigned type, group = 0;

    if (rte_ring_sc_dequeue(stack->transmit_queue, (void **)&packet) ||
        packet == NULL) {
      LOG(LEVEL_ERROR, "udp: selftest: %s: request %zu missing from the "
                       "queue\n",
          what, i);
      return 1;
    }
    type = packet->px[offset_app + 4 + 16];
    while (type != 0 && at + 4 <= packet->length) {
      size_t plen = (size_t)packet->px[at + 2] << 8 | packet->px[at + 3];

      if (plen < 4 || at + plen > packet->length)
        break;
      if (type == 34) { /* Key Exchange: the group is its first field */
        group = (unsigned)packet->px[at + 4] << 8 | packet->px[at + 5];
        break;
      }
      type = packet->px[at];
      at += plen;
    }
    if (group != groups[i]) {
      LOG(LEVEL_ERROR, "udp: selftest: %s: request %zu is in group %u, "
                       "wanted %u\n",
          what, i, group, groups[i]);
      err = 1;
    }
    rte_ring_sp_enqueue(stack->transmit_packet_buffers, packet);
  }
  return err;
}

/***************************************************************************
 * Does a regression test of this module.
 * @return
 *     0 if success, 1 if failure
 ***************************************************************************/
int proto_udp_selftest(void) {
  struct TemplateSet tmplset[1];
  struct TemplateSet *followup[ISAKMP_V2_REQUESTS];
  struct PayloadsUDP *udp_payloads = payloads_udp_create();
  struct PayloadsUDP *oproto_payloads = payloads_oproto_create();
  /* The IKE request each template set must put on the wire for each port:
   * the IKEv1 one from the scanner's own templates, the IKEv2 one from each
   * follow-up's. */
  static const struct {
    int followup; /* -1: the scanner's own probe; else a request's number */
    unsigned port;
    unsigned version; /* the version byte of the request */
    size_t want_len;
  } probes[] = {
      {-1, 500, 0x10, 84},  {-1, 4500, 0x10, 88},
      {0, 500, 0x20, 568},  {0, 4500, 0x20, 572},
      {1, 500, 0x20, 376},  {1, 4500, 0x20, 380},
      {2, 500, 0x20, 408},  {2, 4500, 0x20, 412},
      {3, 500, 0x20, 504},  {3, 4500, 0x20, 508},
      {4, 500, 0x20, 440},  {4, 4500, 0x20, 444},
  };
  macaddress_t mac1, mac2, mac3;
  ipv4address_t ip_them = 0x0A000002; /* 10.0.0.2 */
  ipv4address_t ip_me = 0x0A000001;   /* 10.0.0.1 */
  unsigned char px[2048];
  size_t i;
  int err = 0;

  memset(tmplset, 0, sizeof(tmplset[0]));
  template_packet_init(tmplset,
                       macaddress_from_bytes(&mac1, "\x00\x11\x22\x33\x44\x55"),
                       macaddress_from_bytes(&mac2, "\x66\x55\x44\x33\x22\x11"),
                       macaddress_from_bytes(&mac3, "\x66\x55\x44\x33\x22\x11"),
                       udp_payloads, oproto_payloads, 1 /* Ethernet */,
                       0 /* no entropy */);
  for (i = 0; i < ISAKMP_V2_REQUESTS; i++)
    followup[i] = followup_templates_create(tmplset, i);

  for (i = 0; i < sizeof(probes) / sizeof(probes[0]); i++) {
    struct TemplateSet *set =
        probes[i].followup < 0 ? tmplset : followup[probes[i].followup];
    const struct TemplatePacket *tmpl = &set->pkts[Proto_UDP];
    size_t offset_ip = tmpl->ipv4.offset_ip;
    size_t offset_tcp = tmpl->ipv4.offset_tcp;
    size_t offset_app = tmpl->ipv4.offset_app;
    size_t marker = probes[i].port == 4500 ? 4 : 0;
    size_t length = 0, b, ip_len, udp_len, declared;
    uint64_t want = isakmp_cookie64(0x11223344), got = 0;
    const unsigned char *payload;
    char what[24]; /* the probe, as the messages below name it */

    if (probes[i].followup < 0)
      snprintf(what, sizeof(what), "probe");
    else
      snprintf(what, sizeof(what), "follow-up %d", probes[i].followup);

    template_set_target_ipv4(set, &ip_them, probes[i].port | Templ_UDP,
                             &ip_me, 40000, 0x11223344, px, sizeof(px),
                             &length);
    payload = px + offset_app;
    /* The message's own length field, which does not depend on the payload
     * table: with the marker it must be exactly what was put on the wire. */
    declared = (size_t)payload[marker + 24] << 24 |
               (size_t)payload[marker + 25] << 16 |
               (size_t)payload[marker + 26] << 8 | payload[marker + 27];
    for (b = 0; b < 8; b++)
      got = got << 8 | payload[marker + b];
    ip_len = (size_t)px[offset_ip + 2] << 8 | px[offset_ip + 3];
    udp_len = (size_t)px[offset_tcp + 4] << 8 | px[offset_tcp + 5];

    if (length != offset_app + probes[i].want_len ||
        length - offset_app != marker + declared ||
        payload[marker + 17] != probes[i].version) {
      LOG(LEVEL_ERROR,
          "udp: selftest: %s %u: %zu bytes of IKE version %#x, wanted %zu "
          "bytes of version %#x (marker %zu + message %zu)\n",
          what, probes[i].port,
          length - offset_app, payload[marker + 17], probes[i].want_len,
          probes[i].version, marker, declared);
      err = 1;
    }
    if (got != want ||
        (marker && (payload[0] | payload[1] | payload[2] | payload[3]) != 0)) {
      LOG(LEVEL_ERROR,
          "udp: selftest: %s %u: cookie %#llx and marker %02x%02x%02x%02x\n",
          what, probes[i].port,
          (unsigned long long)got, payload[0], payload[1], payload[2],
          payload[3]);
      err = 1;
    }
    if (ip_len != length - offset_ip || udp_len != probes[i].want_len + 8 ||
        (udp_checksum2(px, offset_ip, offset_tcp, length - offset_tcp) &
         0xFFFF) != 0xFFFF) {
      LOG(LEVEL_ERROR,
          "udp: selftest: %s %u: ip length %zu of %zu, udp length %zu, "
          "checksum %#x\n",
          what, probes[i].port,
          ip_len, length - offset_ip, udp_len,
          udp_checksum2(px, offset_ip, offset_tcp, length - offset_tcp));
      err = 1;
    }
  }

  /* What the follow-up queues: one IKEv2 request per host and port, and
   * one resend when a Notify names a group, whatever the replies. */
  {
    static const unsigned first[] = {14}, resent[] = {20}, both[] = {14, 2};
    struct stack_t *stack = stack_create(mac1, NULL, 0);
    struct UDP_ConnectionTable *udpcon =
        udpcon_create_table(stack, tmplset, 1);
    struct PreprocessedInfo parsed[1];
    struct IsakmpFollowup asked = {1, 0};
    size_t offset_app = followup[0]->pkts[Proto_UDP].ipv4.offset_app;

    memset(parsed, 0, sizeof(parsed[0]));
    parsed[0].ip_version = 4;
    parsed[0].src_ip.version = 4;
    parsed[0].src_ip.ipv4 = ip_them;
    parsed[0].dst_ip.version = 4;
    parsed[0].dst_ip.ipv4 = ip_me;
    parsed[0].port_src = 4500;
    parsed[0].port_dst = 40000;

    /* Three refusals of IKEv1: one request. */
    for (i = 0; i < 3; i++)
      udp_followup_isakmp_v2(udpcon, parsed, 0, &asked);
    err |= queued_requests(stack, offset_app, first, 1, "after IKEv1 refusals");

    /* A Notify naming the group of the request just sent, or a group no
     * request is in, adds nothing. */
    asked.group = 14;
    udp_followup_isakmp_v2(udpcon, parsed, 0, &asked);
    asked.group = 21;
    udp_followup_isakmp_v2(udpcon, parsed, 0, &asked);
    err |= queued_requests(stack, offset_app, NULL, 0,
                           "after a group not to resend");

    /* One naming another group: one resend, however often it comes, and
     * nothing for yet another group afterwards. */
    asked.group = 20;
    for (i = 0; i < 3; i++)
      udp_followup_isakmp_v2(udpcon, parsed, 0, &asked);
    err |= queued_requests(stack, offset_app, resent, 1,
                           "after INVALID_KE_PAYLOAD");
    asked.group = 5;
    udp_followup_isakmp_v2(udpcon, parsed, 0, &asked);
    err |= queued_requests(stack, offset_app, NULL, 0, "after a second group");

    /* Another host gets a request of its own, and a resend. */
    parsed[0].src_ip.ipv4 = 0x0A000003;
    asked.group = 0;
    udp_followup_isakmp_v2(udpcon, parsed, 0, &asked);
    asked.group = 2;
    udp_followup_isakmp_v2(udpcon, parsed, 0, &asked);
    err |= queued_requests(stack, offset_app, both, 2, "for another host");

    udpcon_destroy_table(udpcon);
    stack_destroy(stack);
  }

  for (i = 0; i < ISAKMP_V2_REQUESTS; i++)
    followup_templates_destroy(followup[i]);
  template_packet_cleanup(tmplset);
  payloads_udp_destroy(udp_payloads);
  payloads_udp_destroy(oproto_payloads);
  return err;
}
