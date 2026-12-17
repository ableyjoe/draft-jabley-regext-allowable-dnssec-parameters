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
  SAC137:
    title: "Preparing DNSSEC for Post-Quantum Cryptography"
    author:
      org: ICANN Security and Stability Advisory Committee
    date: 2026-12-11
    refcontent: SSAC Report SAC137
    target: https://itp.cdn.icann.org/en/files/publications/sac-137-11-12-2026-en.pdf
  I-D.jabley-dnsop-pq-dnssec-transition:
    title: "A Transition Plan for Post-Quantum DNSSEC"
    author:
      fullname: Joe Abley
      organization: Cloudflare
    date: 2026
    seriesinfo:
      Internet-Draft: draft-jabley-dnsop-pq-dnssec-transition-00
    refcontent: Work in Progress

--- abstract

The Extensible Provisioning Protocol (EPP) is used to submit DNSSEC
parameters for domain names to domain name registries. Registries
and registrars often restrict the values they accept, and those
restrictions vary from registry to registry. The resulting uncertainty
makes it difficult for DNS operators to adopt new algorithms.
This document recommends that registries and registrars base their
acceptance policies on the IANA registries for DNSSEC algorithms and
digest types, and distinguishes between values that can be accepted
without any local implementation, which are to be accepted unless
denied, and values that require the registry to implement something
first, which may be rejected until it has done so. It also describes
how this policy relates to existing recommendations for CDS and
CDNSKEY processing.

--- middle

# Introduction {#intro}

DNS Security Extensions (DNSSEC) are described in {{!RFC9364}}. The
Extensible Provisioning Protocol (EPP) {{!RFC5730}} is used by
registrars to manage domain names in domain registries, and
{{!RFC5910}} specifies how DNSSEC parameters are conveyed in EPP.

For a signed zone to have a secure delegation, DS data must be
submitted to the parent registry, usually by a registrar using EPP.
Those data identify the algorithm used to sign the zone and the
digest type used to construct the DS record. When the algorithm
changes, new DS data must be submitted.

Guidance on suitable algorithms changes over time. Advances in
cryptanalysis weaken existing algorithms, and new algorithms are
specified to replace them. Each is assigned a new codepoint, and
following current guidance is only possible if registries and
registrars accept it. The transition to post-quantum algorithms,
described in {{I-D.jabley-dnsop-pq-dnssec-transition}}, is one
current example, and its first step is that registries accept DS
data for the new algorithms.

Registries and registrars often constrain the values they accept
using allowlists, whose contents, publication and maintenance vary.
The resulting uncertainty is felt most by DNS operators, which choose
an algorithm once for many zones in many top-level domains, before
any EPP transaction takes place. {{SAC137}} (Recommendation 1) describes
the same problem, observes that accepting an algorithm number for DS
provisioning does not necessarily require implementing the algorithm,
and recommends that ICANN work with generic top-level domain registries
and registrars so that DS records can be provisioned for any algorithm
in {{DNSKEY-IANA}} not marked "&#77;UST NOT" for validation. A DNS
operator that cannot predict
whether a registry will accept a new algorithm risks leaving zones
stuck partway through an algorithm rollover, possibly unnoticed where
DS data are provisioned automatically. Otherwise it can use only
algorithms that every relevant registry is known to accept, or sign
fewer zones. Removing that uncertainty is a modest but real reduction
in the friction of deploying DNSSEC.

The IANA registries {{DNSKEY-IANA}} and {{DS-IANA}} already record
which values are suitable for use with DNSSEC, and are updated as
guidance changes {{RFC9904}}. If registries base their acceptance
policies on those IANA registries, DNS operators can know in advance
which algorithms will be accepted, and newly assigned algorithms
become usable across registries at approximately the same time.

This document recommends a consistent and liberal policy, based on
those IANA registries, for the DNSSEC parameters that registries
and registrars accept in EPP, and describes how that policy relates
to existing recommendations for CDS and CDNSKEY processing {{?RFC7344}}
{{?RFC8078}}. The policy rests on a single principle: a value that
a registry can accept without implementing anything new is accepted,
and a value that would require the registry to implement something
it has not yet implemented may be rejected until it has.


# Conventions and Definitions

This document assumes familiarity with DNS and domain name registration
terminology as defined in {{!RFC9499}}.

In this document, "registry" refers to a domain name registry as
described in {{RFC9499}}. Registries maintained by IANA are always
referred to as "IANA registries".

{::boilerplate bcp14-tagged}


# Scope and DNSSEC Parameters in EPP

This document is concerned with which DNSSEC algorithm and digest
type values registries and registrars accept when DNSSEC parameters
for a delegation are provisioned. Its primary concern is the DS
data interface of EPP, described below. {{mechanisms}} applies the
same principles to the key data interface described in {{Section
4.2 of RFC5910}}, and describes how they relate to CDS and CDNSKEY
processing, for which operational recommendations already exist in
{{?RFC10026}}. This document does not change the contents of the
IANA registries or the requirement levels they record.

{{Section 4.1 of !RFC5910}} defines two child elements of the
`<secDNS:dsData>` element that are relevant to this document:

* `<secDNS:alg>` contains the algorithm number of the DNSKEY
  referenced by the DS record, as described in
  {{Section 5.1.2 of !RFC4034}}; and
* `<secDNS:digestType>` contains the algorithm used to construct
  the digest, as described in {{Section 5.1.3 of !RFC4034}}.

Values for these elements are drawn from the IANA registries
{{DNSKEY-IANA}} and {{DS-IANA}} respectively. Following {{!RFC9904}},
those IANA registries are the canonical source of requirement levels
for each value, and those requirement levels are expected to change
over time.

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
publication in the DNS as a DS RRSet ({{Section 5 of !RFC4034}}).
Each DS resource record includes the fields shown in {{ds-fields}}.

| Field | Field width | Data type |
|-------|-------------|-----------|
| Key Tag | 16 bits | Unsigned integer |
| Algorithm | 8 bits | Unsigned integer |
| Digest Type | 8 bits | Unsigned integer |
| Digest | Variable | Value of the digest of specified type |
{: #ds-fields title="DS Resource Record RDATA Fields"}

Implementing a new algorithm in an existing registry database is,
in principle, a straightforward exercise in allowing a new value
for an existing, fixed-width field. Even values that correspond to
private-use algorithms are practical to support, e.g. to facilitate
some private requirements shared by a registrant and their relying
parties.

Implementing a new digest type, by contrast, might well involve
schema changes to accommodate a new digest length, together with
changes to any code that checks digest lengths. For example, SHA-1
{{RFC4034}} produces a 20-octet digest; SHA-256 {{?RFC4509}}, GOST
R 34.11-2012 {{?RFC9558}} and SM3/GB/T 32905-2016 {{?RFC9563}}
produce a 32-octet digest; SHA-384 {{?RFC6605}} produces a digest
that is 48 octets in size. Codepoints that correspond to private-use
digest types cannot be reliably accepted, since the requirements
for storing digest values from unspecified functions can never be known
with confidence.

Some interfaces also require a registry to compute something itself.
Where DNSSEC parameters are supplied as keys rather than as DS data,
as with the EPP key data interface or CDNSKEY, the registry computes
the digest, and so needs an implementation of the digest type it
uses. Where DNSSEC parameters are taken from CDS or CDNSKEY records
published in the child zone, the registry validates those records
({{Section 4.1 of RFC7344}}, {{Section 3 of ?RFC9975}}), and so
needs an implementation of an algorithm used in the chain of trust
it validates. By contrast, the algorithm number in DS data or in a
key is carried as an opaque value: computing a key tag does not
depend on the algorithm for any algorithm that {{deny}} allows.

This document therefore distinguishes between two kinds of value:

* values that a registry can accept without implementing anything
  new, because it only needs to store and publish them; and

* values that a registry cannot accept until it has implemented
  something, such as a digest type whose digests it cannot store or
  compute, or an algorithm it needs to validate CDS or CDNSKEY
  records.

The recommendations in {{recommendations}} require the first kind
to be accepted, and allow the second kind to be rejected until the
necessary implementation work has been done. In this document, a
registry or registrar "supports" a digest type or algorithm for a
particular interface if it has done whatever implementation work
that interface requires for it.


# Recommendations for Registries and Registrars {#recommendations}

## Default Policy {#default}

Registries and registrars MUST accept any `<secDNS:alg>` value that
is not excluded by {{deny}}, when it is accompanied by a
`<secDNS:digestType>` value that they support. In particular, they
MUST NOT reject an algorithm value because they do not themselves
implement the corresponding algorithm: accepting DS data for it
requires no implementation work, and cannot cause validation
failures for the zone concerned ({{unsupported}}).

Registries and registrars SHOULD accept any `<secDNS:digestType>`
value that is not excluded by {{deny}}. They MAY reject a digest
type value that they do not yet support (see {{implementation}}).
A registry or registrar that does so SHOULD say so in its published
policy ({{publication}}) and SHOULD add support as described in
{{current}}.

Registries and registrars SHOULD NOT reject values on any other
basis. For a registrar, this applies to values received from
registrants and DNS operators through whatever interface the registrar
provides.

A registrar SHOULD NOT apply restrictions beyond those applied by
the registry for the domain name concerned. A registrar is not
expected to accept a value that the registry would reject, and can
instead report the registry's rejection to the registrant.


## Values to Deny {#deny}

<!-- Note to the RFC Editor and future authors: quoted requirement
levels in this section and in the "CDS and CDNSKEY" section (such
as "MUST NOT") name values in the IANA registries, not requirements
of this document, and are deliberately not tagged as BCP 14 keywords.
In the kramdown-rfc source their first letter is written as a numeric
character reference so that the bcp14-tagged boilerplate leaves them
alone. -->

Registries and registrars SHOULD reject a `<secDNS:alg>` value
unless its "Zone Signing" column in {{DNSKEY-IANA}} is "Y" and its
"Use for DNSSEC Validation" column is not "&#77;UST NOT". This allows
the values reserved for private algorithms.

Registries and registrars SHOULD reject a `<secDNS:digestType>`
value unless its "Use for DNSSEC Delegation" and "Use for DNSSEC
Validation" columns in {{DS-IANA}} both contain a requirement level
other than "&#77;UST NOT". The "Use for DNSSEC Delegation" column
concerns the DS records that the registry itself publishes, so a
registry following it does not publish DS records with a digest type
that it is told not to use, such as SHA-1. This does not allow values
reserved for private use (see {{implementation}} for discussion).

These rules exclude values that are unassigned, cannot appear in
DS records, are not to be used in published DS records, or are no
longer expected to be validated. DS data
containing such values provide no security benefit and could suggest
that a zone is protected when it is not, and rejecting them also
catches errors in submitted data. The rules apply to the current
contents of the IANA registries, which are expected to change over
time, not to a fixed snapshot of them.


## Existing DS Data {#existing}

The contents of the IANA registries change over time, so DS data
that were accepted in the past may later include values that {{deny}}
would exclude.

Registries and registrars MUST NOT reject a request to remove DS
data on the grounds that they contain values that would be denied
under {{deny}}.

Registries and registrars SHOULD NOT reject an otherwise acceptable
request on the grounds that DS data already associated with the domain
name contain values that would be denied under {{deny}}.

For example, suppose DS data specifying DNSSEC algorithm 1 (RSA/MD5)
were associated with the domain name EXAMPLE.ORG at a time when that
algorithm was acceptable. Algorithm 1 is now excluded by {{deny}},
so a request to add further DS data with that algorithm number would
be rejected. A request to remove the existing DS data that specifies
algorithm 1 is nevertheless accepted, and a request to update other
data associated with the domain name, such as its name servers or
contact information, is not rejected merely because those DS data
are still present.

## Keeping Current {#current}

Registries and registrars SHOULD reflect changes to {{DNSKEY-IANA}}
and {{DS-IANA}} in their acceptance policy as soon as is reasonably
practicable, and in any event without undue delay. For values that
can be accepted without implementation work, this means updating
an allowlist. For values that cannot, such as a newly assigned
digest type, it means doing that work.

An example script which generates an allowlist directly from the
IANA registries can be found in {{generator}}. An operator could
use automatically-generated allowlists to react to changes and
trigger internal processes to update configuration deployed in
production.

## Other Mechanisms {#mechanisms}

### EPP Key Data Interface

Where DNSSEC parameters are supplied as keys using the EPP key data
interface ({{Section 4.2 of RFC5910}}), the registry chooses the
digest type and computes the digest itself, using a digest type
that it supports. The algorithm value is treated in the same way
as `<secDNS:alg>` in {{default}} and {{deny}}, and MUST NOT be
rejected because the registry does not implement the algorithm. The
recommendations in {{existing}}, {{current}} and {{publication}}
apply in the same way as for the DS data interface.

### CDS and CDNSKEY {#cds}

<!-- Quoted requirement levels below are IANA registry values, not
BCP 14 keywords; see the note in the "Values to Deny" section. -->

The processing of CDS and CDNSKEY records by a parent {{RFC7344}}
{{RFC8078}} {{?RFC9615}} {{RFC9975}} is the subject of operational
recommendations in {{RFC10026}}. This document does not modify those
recommendations, and in particular does not relax the acceptance
checks in {{Section 4 of RFC10026}}.

Those checks ({{Section 4.1 of RFC10026}}, item 1b, and
{{Section 4.2.1 of RFC10026}}) require the parent to confirm that a
DS RRset derived from CDS or CDNSKEY records would allow the child
zone to be validated, using an algorithm and digest type whose "Use
for DNSSEC Validation" requirement level is "&#82;ECOMMENDED" or "&#77;UST".
Since "&#77;UST" is not a permitted value in that column
({{Section 2.2 of RFC9904}}), in practice this means "&#82;ECOMMENDED".

An algorithm or digest type assigned under the Specification
Required policy has the value "&#77;AY" in every column, and any other
value requires Standards Action ({{Section 2.2 of RFC9904}}). Newly
assigned algorithms are therefore likely to start at "&#77;AY". A DS
RRset whose only algorithm has that requirement level therefore
cannot be provisioned through CDS or CDNSKEY processing that follows
{{RFC10026}}. The same document
notes that its checks need not be applied to DS data that are
provisioned manually ({{Section 4.2.1 of RFC10026}}). The EPP DS
data interface, and the recommendations in this document that apply
to it, therefore remain the means by which DS data for such
algorithms can be provisioned.

Where {{RFC10026}} leaves a choice to the parent, for example in
the choice of digest types to publish when computing DS records
from CDNSKEY records, registries SHOULD make that choice consistently
with {{default}} and {{deny}}. A registry SHOULD NOT decline to act
on CDS or CDNSKEY records solely because they also refer to an
algorithm that it does not support, where the checks in {{RFC10026}}
can be satisfied using one that it does. This is the situation
during an algorithm rollover.

### Consistency Between Mechanisms

The set of values that a registry accepts can legitimately differ
between mechanisms, but only to the extent that a mechanism requires
implementation work that the registry has not yet done, or is subject
to the additional checks in {{RFC10026}}.

## Publication {#publication}

Registries and registrars SHOULD publish their policy for accepting
DNSSEC parameters, for each mechanism through which they accept
them and including any digest types or algorithms that they do not
yet support, at a stable and publicly accessible location, so that
registrants and DNS operators can make informed choices. The published
policy SHOULD state whether it follows this document and SHOULD
describe any respect in which it does not. For registries that
publish a DNSSEC Practice Statement {{?RFC6841}}, that document is
a suitable location.


# Operational Considerations {#operational}

Registry and registrar systems that process DS data, including
systems that generate zone data or publish registration data, may
encounter algorithm and digest type values they have not seen before.
Such systems need to handle unfamiliar values without failure, for
example by treating them as opaque numbers: a failure in a registry's
own systems could affect many delegations, not only the one
concerned.


# Security Considerations {#security}

## Unsupported Algorithms and Digest Types {#unsupported}

The recommendations in {{recommendations}} cause registries and
registrars to accept algorithm values, and potentially digest type
values, that they and some validators may not implement.

A validator that does not support the algorithm specified in a DS
record, or that does not support its digest type, disregards that
record ({{Section 5.2 of !RFC4035}}, {{Section 5.2 of !RFC6840}}).
If no remaining DS record for a delegation uses a supported algorithm
and digest type, the validator treats the child zone as unsigned.
Accepting such values therefore cannot cause a validator to treat
a correctly signed zone as bogus. At worst the zone is unsigned
from the point of view of validators that lack support, which is no
worse than if the DS data had been rejected.

Registrants and DNS operators who submit DS data using only algorithms
that are not yet widely supported should understand that their zones
are unlikely to be successfully validated. This also applies to
private algorithm values (253 and 254) in {{DNSKEY-IANA}}.


## Weak Algorithms and Digest Types

A validator may accept any valid chain of trust from the parent to
the child, regardless of what other algorithms are present ({{Section
5.11 of RFC6840}}). The security of a signed delegation is therefore
limited by the weakest algorithm and digest type in its DS data that
validators still accept. Publishing DS data that use a weak algorithm
or digest type alongside DS data that use a strong one does not
preserve the strength of the stronger combination.

The values denied in {{deny}} add no assurance. Algorithms that are
deprecated for signing, and digest types that are discouraged but not
forbidden for delegation, represent a greater risk while they are
still validated. This document does not recommend rejecting them,
since doing so would interfere with DNS operators and registrants
who have not yet completed an algorithm rollover. A digest type marked
"&#77;UST NOT" for delegation is rejected ({{deny}}); a rollover never
requires one, since a supported digest type can always be used
instead, and DS data already using it are handled as described in
{{existing}}.  The risk of using
a weak algorithm or digest type falls mainly on the zone concerned
and the zones beneath it.


## Unauthorised Changes

An attacker who can submit DS data for a domain name, for example
by compromising a registrant's account at a registrar, could submit
DS data containing arbitrary values. Accepting a wider range of
values does not materially change the impact of such an attack. An
attacker with that access could already remove the DS data or change
the delegation itself.


## Algorithm Agility

Policies that are too restrictive, or that are not kept current
({{current}}), can prevent DNS operators and registrants from moving
away from algorithms that are becoming weaker or from adopting new
ones, prolonging exposure to the weaknesses that algorithm agility
is meant to address. {{SAC137}} makes the same point, including the
need for a prompt move to a different algorithm, traditional or
post-quantum, if the one in use is no longer considered sufficiently
secure. For post-quantum algorithms, the consequences of that delay
are discussed in {{I-D.jabley-dnsop-pq-dnssec-transition}}.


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
# registries as described in Section 5.2 of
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
    # not "MUST NOT"; this allows private algorithms
    return col(r, "signing") == "Y" and \
        col(r, "usevalid") != "MUST NOT"


def digest_ok(r):
    # "Use for DNSSEC Delegation" and "Use for DNSSEC Validation"
    # both contain a requirement level other than "MUST NOT"
    return all(col(r, c) not in ("", "MUST NOT")
               for c in ("usedeleg", "usevalid"))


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
    "updated": "2026-12-03",
    "allow": [5, 7, 8, 10, 13, 14, 15, 16, 17, 18, 19, 23, 253, 254]
  },
  "secDNS:digestType": {
    "updated": "2026-01-13",
    "allow": [2, 4, 5, 6]
  }
}
~~~

# Change History

This section is intended to be removed before publication.

## draft-jabley-regext-allowable-dnssec-parameters-00

Initial draft circulated for comment.

## draft-jabley-regext-allowable-dnssec-parameters-01

Added a script to illustrate how allow lists might be constructed
using the machine interface to the relevant IANA registries.

## draft-jabley-regext-allowable-dnssec-parameters-02

Added a section on implementation decisions, and discussion on the
relative simplicity of managing allowlists for algorithm numbers
vs. digest types, given the potential implications of different digest
sizes on (e.g.) database schemas. Correspondingly, tightened the
restrictions around private-use digest types and reflected that change
in the recommendations in the example script. Extended the scope to
the EPP key data interface, and reorganised the recommendations around
a single principle: values that need no local implementation MUST be
accepted, and values that do (e.g. new digest types) MAY be rejected
until the registry has implemented them. Described the relationship
with CDS/CDNSKEY processing and RFC 10026, which this document does not
modify, and why the EPP DS data interface remains the route for newly
assigned algorithms.  Removed the arbitrary targets for implementing
changes and replaced with text that reflects intent. Added an example
to {{existing}} in the hope that it is now clearer.

## draft-jabley-regext-allowable-dnssec-parameters-03

Shortened the introduction and removed repetition between the
recommendations and the security considerations. Referred to
draft-jabley-dnsop-pq-dnssec-transition for the post-quantum
transition, of which this document is the first step, instead of
describing it here. Regenerated the example allowlist output, which
now includes algorithm 19. Added a note on the use of AI tools in
preparing the document. Digest types marked "&#77;UST NOT" for delegation in the IANA
registry are now rejected, so that registries do not publish SHA-1
DS records; regenerated the example allowlist output accordingly.
Cited SSAC report SAC137, which recommends the same policy for
algorithm numbers.


# Acknowledgments
{:numbered="false"}

Bas Westerbaan provided post-quantum energy. Scott Hollenbeck and
Gavin Brown provided welcome encouragement. Mark Andrews provided
suggestions which made the text clearer. Various helpful experts
in the regext working group raised concerns about the operational
wisdom of accepting new digest types. Karl Dyson provided helpful
suggestions around timeliness of change processing.

This document was prepared with the help of two AI tools. Claude
Code (Anthropic) was used to explore ideas, to research prior work, to
check statements about other documents and IANA registries, and to
check the document for internal consistency. Lumo (Lumo Max 2.0) was
used for an independent review of the document before submission.
The text and example code was written and edited by the author and by both tools,
and it is difficult to assess precisely how much of it each
contributed. The author reviewed the final text and is responsible
for its content.
