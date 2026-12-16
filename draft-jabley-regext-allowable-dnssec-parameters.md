---
title: "Acceptance of DNSSEC Parameters in EPP"
#abbrev: "TODO - Abbreviation"
category: bcp

docname: draft-jabley-regext-allowable-dnssec-parameters-latest
submissiontype: IETF  # also: "independent", "editorial", "IAB", or "IRTF"
number:
date:
consensus: true
v: 3
area: "Operations and Management"
workgroup: "Registration Protocols Extensions"
keyword:
 - dnssec
 - epp
venue:
  group: "Registration Protocols Extensions"
  type: "Working Group"
  mail: "regext@ietf.org"
  arch: "https://mailarchive.ietf.org/arch/browse/regext/"
  github: "ableyjoe/draft-jabley-regext-allowable-dnssec-parameters"
  latest: "https://ableyjoe.github.io/draft-jabley-regext-allowable-dnssec-parameters/draft-jabley-regext-allowable-dnssec-parameters.html"

author:
 -
    fullname: Joe Abley
    organization: Cloudflare
    email: jabley@cloudflare.com

normative:
  DNSKEY-IANA:
    title: DNS Security Algorithm Numbers
    author:
      org: IANA
    target: https://www.iana.org/assignments/dns-sec-alg-numbers

  DS-IANA:
    title: Digest Algorithms
    author:
      org: IANA
    target: https://www.iana.org/assignments/ds-rr-types

informative:

--- abstract

The Extensible Provisioning Protocol (EPP) is used to submit DNSSEC
parameters for domain names to domain name registries. Registries
and registrars often restrict the values they accept, and those
restrictions vary from registry to registry. The resulting uncertainty
makes it difficult for DNS operators to adopt new algorithms.  This
document recommends that registries and registrars base their
acceptance policies on the IANA registries for DNSSEC algorithms
and digest types.

--- middle

# Introduction {#intro}

DNS Security Extensions (DNSSEC) are described in {{!RFC9364}}. The
Extensible Provisioning Protocol (EPP) {{!RFC5730}} is used by
registrars to manage domain names in domain registries, and
{{!RFC5910}} specifies how DNSSEC parameters are conveyed in EPP.

For a signed zone to have a secure delegation, DS data must be
submitted to the parent registry, usually by a registrar using EPP.
That data identifies the algorithm used to sign the zone and the
digest type used to construct the DS record. When the algorithm
changes, new DS data must be submitted.

Guidance on suitable algorithms changes over time. Advances in
cryptanalysis weaken existing algorithms, and new algorithms are
being developed, for example to resist cryptanalysis by quantum
computers. Each new algorithm or digest type specified for DNSSEC is
assigned a new codepoint, and following current guidance is only
possible if registries and registrars accept those codepoints.

Registries and registrars often constrain the values they accept
using allowlists. What those allowlists contain, whether they are
published and how they are maintained varies, and this inconsistency
makes new algorithms difficult to deploy.

The inconsistency is felt most by DNS operators. The algorithm used
for a zone is generally chosen by the DNS operator that signs it,
which may or may not be the registrar, and that choice is typically
made once for many zones in many top-level domains, before any EPP
transaction takes place. A DNS operator that cannot predict whether
a registry will accept a new algorithm risks leaving zones stuck
partway through an algorithm rollover, unable to retire the old
algorithm because DS data for the new one was rejected. Where DS
data is provisioned automatically, there may be nobody in a position
to notice the rejection.

Faced with this uncertainty, a DNS operator can use only algorithms
that every relevant registry is known to accept, limiting registrants
to what the most conservative registry allows. Alternatively, it can
sign only zones whose registries have known policies, or not sign
zones at all. DNSSEC deployment faces many obstacles, most of which
are outside the scope of this document. Unpredictable registry policy
is one of them, and removing it is a modest but real reduction in the
friction associated with deploying DNSSEC.

The IANA registries {{DNSKEY-IANA}} and {{DS-IANA}} already record
which values are suitable for use with DNSSEC, and are updated as
guidance changes {{RFC9904}}. If registries base their acceptance
policies on those IANA registries, DNS operators can know in advance
which algorithms will be accepted, and newly assigned algorithms
become usable across registries at approximately the same time.

This document recommends a consistent and liberal policy, based on
those IANA registries, for the DNSSEC parameters that registries and
registrars accept in EPP.

Where registries provide other interfaces for the management of
DNSSEC parameters for registered domains, e.g. using CDS or CDNSKEY
{{RFC8078}} this document recommends that their corresponding
acceptance policy be consistent with what a registry has implemented
for EPP.


# Conventions and Definitions

This document assumes familiarity with DNS and domain name registration
terminology as defined in {{!RFC9499}}.

In this document, "registry" refers to a domain name registry as
described in {{RFC9499}}. Registries maintained by IANA are always
referred to as "IANA registries".

{::boilerplate bcp14-tagged}


# DNSSEC Parameters in EPP

This document is concerned only with which `<secDNS:alg>` and
`<secDNS:digestType>` values registries and registrars accept in the
DS data interface. The key data interface described in
{{Section 4.2 of RFC5910}} is out of scope. This document does not
change the contents of the IANA registries or the requirement levels
they record.

{{Section 4.1 of !RFC5910}} defines two child elements of the
`<secDNS:dsData>` element that are relevant to this document:

* `<secDNS:alg>` contains the algorithm number of the DNSKEY
  referenced by the DS record, as described in
  {{Section 5.1.2 of !RFC4034}}; and
* `<secDNS:digestType>` contains the algorithm used to construct
  the digest, as described in {{Section 5.1.3 of !RFC4034}}.

Values for these elements are drawn from the IANA registries
{{DNSKEY-IANA}} and {{DS-IANA}} respectively. Following
{{!RFC9904}}, those IANA registries are the canonical source of
requirement levels for each value, and those requirement levels are
expected to change over time.

This document refers to the following columns in {{DNSKEY-IANA}}:

* "Zone Signing", which indicates whether an algorithm may appear
  in DNSKEY, RRSIG and DS records;
* "Use for DNSSEC Signing", which gives the requirement level for
  using an algorithm to sign zones; and
* "Use for DNSSEC Validation", which gives the requirement level for
  using an algorithm in DNSSEC validators.

This document refers to the following columns in {{DS-IANA}}:

* "Use for DNSSEC Delegation", which gives the requirement level for
  using a digest type in DS records published by authoritative
  servers; and
* "Use for DNSSEC Validation", which gives the requirement level for
  using a digest type in DNSSEC validators.

The "Implement for" columns in those IANA registries describe
requirements for software implementations rather than for the
operation of a zone, and are not used by this document.


# Implementation Considerations {#implementation}

A registry is, at its core, a database service. For a database to
be operated reliably at scale, it is important to have an accurate
understanding of the data types that are stored and the relationship
between them.

The DNSSEC information that a registry must manage on behalf of a
registrar, and in turn on behalf of a registrant, is intended for
publication in the DNS as a DS RRSet {{Section 5 of !RFC4035}}.
Each DS resource record includes the following fields:

| Field | Field width | Data type |
| Key Tag | 16 bits | Unsigned integer |
| Algorithm | 8 bits | Unsigned integer |
| Digest Type | 8 bits | Unsigned integer |
| Digest | Variable | Value of the digest of specified type |

Implementing a new algorithm in an existing registry database is,
in principle, a straightforward exercise in allowing a new value
for an existing, fixed-width field. Even values that correspond
to private-use algorithms are practical to support, e.g. to
facilitate some private requirements shared by a registrant and
their relying parties.

Implementing a new digest type, by contrast, might well involve
schema changes to accommodate the range of possible values for a
new digest type. For example, SHA-256 {{RFC4059}} GOST R 34.11-2012
{{RFC9558}} and SM3/GB/T 32905-2016 {{RFC9563}} produce a 32-octet
digest; SHA-384 {{RFC6605}} produces a digest that is 48 octets in
size. Codepoints that correspond to private-use digest types cannot
be reliably accepted, since the requirements for storing digest
values from unknown functions can never be known with confidence.

The recommendations in {{recommendations}} are made with these
considerations in mind. Accepting a new DNSSEC algorithm is relatively
safe and straightforward; a new digest type could well take more
work.


# Recommendations for Registries and Registrars {#recommendations}

## Default Policy {#default}

Registries and registrars SHOULD accept any value of the
`<secDNS:alg>` and `<secDNS:digestType>` elements that is not
excluded by {{deny}}, and SHOULD NOT reject values on any other
basis. For a registrar, this applies to values received from
registrants and DNS operators through whatever interface the
registrar provides.

In particular, registries and registrars SHOULD NOT reject a value
solely because they do not themselves implement the corresponding
algorithm. A validator that does not support the algorithm or digest
type specified in a DS record disregards that record
({{Section 5.2 of !RFC4035}}, {{Section 5.2 of !RFC6840}}), so
accepting such values cannot cause validation failures for the zone
concerned.

A registrar SHOULD NOT apply restrictions beyond those applied by the
registry for the domain name concerned. A registrar is not expected
to accept a value that the registry would reject, and can instead
report the registry's rejection to its customer.


## Values to Deny {#deny}

Registries and registrars SHOULD reject a `<secDNS:alg>` value unless
its "Zone Signing" column in {{DNSKEY-IANA}} is "Y" and its "Use for
DNSSEC Validation" column is not "MUST NOT". This admits the values
reserved for private algorithms.

Registries and registrars SHOULD reject a `<secDNS:digestType>` value
unless its "Use for DNSSEC Validation" column in {{DS-IANA}} contains
a requirement level other than "MUST NOT". This does not admit values
reserved for private use (see {{implementation}} for discussion).

These rules exclude values that are unassigned, cannot appear in DS
records, or are no longer expected to be validated. DS data
containing such values provide no security benefit and could
suggest that a zone is protected when it is not, and rejecting them
also catches errors in submitted data. The rules apply to the current
contents of the IANA registries, which are expected to change over
time, not to a fixed snapshot of them.


## Existing DS Data {#existing}

The contents of the IANA registries change over time, so DS data
that was accepted in the past may later include values that
{{deny}} would exclude.

Registries and registrars MUST NOT reject a request to remove DS
data on the grounds that it contains values that would be denied
under {{deny}}.

Registries and registrars SHOULD NOT reject an otherwise acceptable
request on the grounds that DS data already associated with the
domain name contains values that would be denied under {{deny}}.

For example, suppose the domain name EXAMPLE.ORG was last updated
at a time when DNSSEC algorithm 1 (RSA/MD5) was acceptable. It is
no longer permitted, so it is no longer allowed to issue an update
to add DS data with that algorithm number. However, it MUST be
allowed for other data associated with that domain name to be
updated, such as nameservers and contact information, and it MUST
be allowed for the DS data that specifies algorithm 1 to be removed.

## Keeping Current {#current}

Registries and registrars SHOULD reflect changes to {{DNSKEY-IANA}}
and {{DS-IANA}} in their acceptance policy as soon as is reasonably
practicable, and in any event without without undue delay.

An example script which generates an allowlist directly from the
IANA registries can be found in {{generator}}. An operator could
use automatically-generated allowlists to react to changes and
trigger internal processes to update configuration deployed in
production.

## Other Mechanisms

Where registries provide other interfaces for the management of
DNSSEC parameters for registered domains, e.g. using CDS or CDNSKEY
{{RFC8078}}, their corresponding acceptance policy SHOULD be
consistent with what a registry has implemented for EPP.

An example of reasonable divergence between the values allowed using
different mechanisms might be the implementation of a particular
digest algorithm. While an EPP DS data interface only needs to know
a digest type and the size of the corresponding digest to provide
support, a CDNSKEY interface requires that the hash algorithm
actually be implemented in order to generate the digest from the
published public key. The allowable digest types in this example
might differ between the CDNSKEY and the EPP DS data interfaces.

## Publication {#publication}

Registries and registrars SHOULD publish their policy for accepting
DNSSEC parameters and the mechanisms available to do so at a stable
and publicly accessible location, so that registrants and DNS
operators can make informed choices. The published policy SHOULD
state whether it follows this document and SHOULD describe any
respect in which it does not. For registries that publish a DNSSEC
Practice Statement {{?RFC6841}}, that document is a suitable location.


# Operational Considerations {#operational}

Registry and registrar systems that process DS data, including
systems that generate zone data or publish registration data, may
encounter algorithm and digest type values they have not seen before.
Such systems need to handle unfamiliar values without failure, for
example by treating them as opaque numbers. A failure in a registry's
own systems caused by an unfamiliar value could affect many
delegations, not only the one concerned, and is a more significant
risk than any effect on validation.


# Security Considerations {#security}

## Unsupported Algorithms and Digest Types

The recommendations in {{recommendations}} cause registries and
registrars to accept algorithm and digest type values that they, and
some validators, may not implement.

A validator that does not support the algorithm specified in a DS
record, or that does not support its digest type, disregards that
record ({{Section 5.2 of RFC4035}}, {{Section 5.2 of !RFC6840}}). If
no remaining DS record for a delegation uses a supported algorithm
and digest type, the validator treats the child zone as unsigned.
Accepting such values therefore cannot cause a validator to treat a
correctly signed zone as bogus. The worst outcome is that the zone
is unsigned from the point of view of validators that lack support.
This is no worse than if the DS data had been rejected.

Registrants and DNS operators who submit DS data using only algorithms
that are not yet widely supported should understand that their zones
are unlikely to be successfully validated. This also applies to
private algorithm values (253 and 254) in {{DNSKEY-IANA}}.


## Weak Algorithms and Digest Types

A validator may accept any valid chain of trust from the parent to
the child, regardless of what other algorithms are present
({{Section 5.11 of RFC6840}}). The security of a signed delegation is
therefore limited by the weakest algorithm and digest type in its DS
data that validators still accept. Publishing DS data that uses a
weak algorithm or digest type alongside DS data that uses a strong
one does not preserve the strength of the stronger combination.

The values denied in {{deny}} add no assurance. Values that are
deprecated for signing or delegation but are still validated represent
a greater risk. This document does not recommend rejecting them,
since doing so would interfere with DNS operators and registrants
who have not yet completed an algorithm rollover.  The risk of using
a weak algorithm or digest type falls mainly on the zone concerned
and the zones beneath it.


## Unauthorised Changes

An attacker who can submit DS data for a domain name, for example by
compromising a registrant's account at a registrar, could submit DS
data containing arbitrary values. Accepting a wider range of values
does not materially change the impact of such an attack. An attacker
with that access could already remove the DS data or change the
delegation itself.


## Algorithm Agility

Policies that are too restrictive, or that are not kept current
({{current}}), can prevent DNS operators and registrants from moving
away from algorithms that are becoming weaker or from adopting new
ones, such as those designed to resist cryptanalysis by quantum
computers. This prolongs exposure to the weaknesses that algorithm
agility is meant to address. The recommendations in this document
are intended to remove that obstacle while still allowing registries
and registrars to exclude values that offer no security benefit.


# IANA Considerations {#iana}

This document has no IANA actions.


--- back

# Example Allowlist Generator {#generator}

The following short script, written in Python 3 using only its
standard library, retrieves {{DNSKEY-IANA}} and {{DS-IANA}} in XML
form and prints allowlists for `<secDNS:alg>` and `<secDNS:digestType>`
constructed according to {{deny}}, together with the date on which
each IANA registry was last updated. It illustrates how a registry
or registrar might generate an allowlist automatically and compare
it with the one it has deployed, for example in order to follow
{{current}}.

~~~ python
#!/usr/bin/env python3
#
# Print allowlists for the EPP <secDNS:alg> and <secDNS:digestType>
# elements, derived from the current contents of the IANA
# registries as described in Section 4.2 of
# draft-jabley-regext-allowable-dnssec-parameters.

import json
import urllib.request
import xml.etree.ElementTree as ET

IANA = "https://www.iana.org/assignments/"
NS = {"i": "http://www.iana.org/assignments"}


def col(record, tag):
    return record.findtext("i:" + tag, "", NS).strip()


def alg_ok(r):
    # "Zone Signing" is "Y" and "Use for DNSSEC Validation" is
    # not "MUST NOT"; this admits the private algorithms
    return col(r, "signing") == "Y" and \
        col(r, "usevalid") != "MUST NOT"


def digest_ok(r):
    # "Use for DNSSEC Validation" contains a requirement level
    # other than "MUST NOT", or the value is for private use
    return col(r, "usevalid") not in ("", "MUST NOT"))


def allowlist(name, number, ok):
    url = IANA + name + "/" + name + ".xml"
    with urllib.request.urlopen(url) as f:
        root = ET.parse(f).getroot()
    # the table we want is the first sub-registry, "<name>-1"
    path = "i:registry[@id='" + name + "-1']/i:record"
    allow = []
    for r in root.iterfind(path, NS):
        if ok(r):
            lo, _, hi = col(r, number).partition("-")
            allow += range(int(lo), int(hi or lo) + 1)
    return {"updated": root.findtext("i:updated", "", NS),
            "allow": sorted(allow)}


print(json.dumps({
    "secDNS:alg":
        allowlist("dns-sec-alg-numbers", "number", alg_ok),
    "secDNS:digestType":
        allowlist("ds-rr-types", "value", digest_ok),
}, indent=2))
~~~
{: sourcecode-markers="true" sourcecode-name="secdns-allowlist.py"}

At the time of writing, the program produced the following output,
reformatted here for brevity:

~~~ json
{
  "secDNS:alg": {
    "updated": "2026-08-10",
    "allow": [5, 7, 8, 10, 13, 14, 15, 16, 17, 18, 23, 253, 254]
  },
  "secDNS:digestType": {
    "updated": "2026-01-13",
    "allow": [1, 2, 4, 5, 6]
  }
}
~~~

# Incomplete Change History

This section should be removed before publication.

## draft-jabley-regext-allowable-dnssec-parameters-00

Initial draft circulated for comment.

## draft-jabley-regext-allowable-dnssec-parameters-01

Added a script to illustrate how allow lists might be constructed
using the machine interface to the relevant IANA registries.

## draft-jabley-regext-allowable-dnssec-parameters-02

Added a section on implementation decisions, and discussion on the
relative simplicity of managing allowlists for algorithm numbers
vs. digest types, given the potential implications of different
digest sizes on (e.g.) database schemas. Correspondingly, tightened
the restrictions around private-use digest types and reflected that
change in the recommendations in the example script. Confirmed that
CDS/CDNSKEY and EPP policies should be consistent. Removed the
arbitrary targets for implementing changes and replaced with text
that reflects intent. Added an example to {{existing}} in the hope
that is now clearer.


# Acknowledgments
{:numbered="false"}

Bas Westerbaan provided post-quantum energy. Scott Hollenbeck and
Gavin Brown provided welcome encouragement. Mark Andrews provided
suggestions which made the text clearer. Various helpful experts
in the regext working group raised concerns about the operational
wisdom of accepting new digest types. Karl Dyson provided helpful
suggestions around timliness of change processing.

