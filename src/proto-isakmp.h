#ifndef PROTO_ISAKMP_H
#define PROTO_ISAKMP_H
#include <stddef.h>
#include <stdint.h>
#include <time.h>

struct Banner1;
struct Output;
struct PreprocessedInfo;

/* What a reply is. */
struct IsakmpInfo {
  unsigned version;  /* 1 or 2 */
  int is_notify;     /* an IKEv1 Notify payload is present */
  unsigned ke_group; /* the DH group an IKEv2 INVALID_KE_PAYLOAD names; 0 */
};

/* What a reply asks the caller to send next: an IKEv2 request, and once
 * more with another key exchange group where group is not 0. */
struct IsakmpFollowup {
  int request;
  unsigned group;
};

/* Does a regression test.
 * @return
 *     0 if success, 1 if failure */
int isakmp_selftest(void);

/* The 64-bit initiator cookie that the ISAKMP probes stamp for the
 * scanner's 32-bit sequence number. */
uint64_t isakmp_cookie64(uint64_t seqno);

/* Stamps that cookie into an outgoing probe: plain ISAKMP (UDP 500) and
 * NAT-T ISAKMP behind its 4-byte non-ESP marker (UDP 4500). */
unsigned isakmp_set_cookie(unsigned char *px, size_t length, uint64_t seqno);
unsigned isakmp_nat_set_cookie(unsigned char *px, size_t length,
                               uint64_t seqno);

/* Decodes an ISAKMP reply from UDP port 500 or 4500. A reply that is not
 * ISAKMP falls back to default_udp_parse(). Unless it is NULL, *followup
 * says what the reply asks for, and only when it echoes the cookie of our
 * probe: the IKEv2 request, for an IKEv1 Notify (the gateway refused IKEv1,
 * and an IKEv2 request to the same port gets a real answer from most such
 * gateways); that request again, with the group an INVALID_KE_PAYLOAD names. */
unsigned isakmp_handle_response(struct Banner1 *banner1, struct Output *out,
                                time_t timestamp, const unsigned char *px,
                                size_t length,
                                struct PreprocessedInfo *parsed,
                                uint64_t entropy,
                                struct IsakmpFollowup *followup);

#endif
