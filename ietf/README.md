# IETF Internet-Draft submission package

The protocol proposal is authored in RFCXML v3. The source document is `draft-adae-agent-delegation-attestation-00.xml`; the reproducibly generated plaintext rendering is `draft-adae-agent-delegation-attestation-00.txt`.

## Document positioning

- Intended category: Informational individual submission for technical review.
- It is not an IETF standard, an IETF Working Group document, or a SPIFFE/SPIRE-endorsed design.
- It specifies a composable application-delegation profile that consumes workload identities; it does not modify SPIFFE or SPIRE specifications.
- No IANA registry or allocation is requested.
- The wire profile and reference implementation are versioned separately. The draft describes protocol semantics, not a product guarantee or production service.

## Validation

The RFCXML source was rendered with `xml2rfc 3.35.0` on 2026-12-02. The IETF Tools `idnits` submission-mode check against the RFCXML source reported **pass, 0 errors, 0 warnings, and 0 comments**. Before formal submission, regenerate the plaintext file from the exact final XML and run the current IETF Author Tools validator against that plaintext as well.

Reproduce the renderings with the pinned toolchain:

~~~bash
python -m pip install xml2rfc==3.35.0
xml2rfc --v3 draft-adae-agent-delegation-attestation-00.xml \
  --text draft-adae-agent-delegation-attestation-00.txt
xml2rfc --v3 draft-adae-agent-delegation-attestation-00.xml \
  --html draft-adae-agent-delegation-attestation-00.html
~~~

Check every warning that applies. Verify the extracted title, author, date, document name, and expiry in Datatracker before posting.

## Before posting

1. Replace the group author metadata in the XML with the accountable individual author(s), their organization, and a monitored contact address. The current group-author form is a preparation placeholder, not final submission metadata.
2. Confirm the submitter has authority to contribute the text and understands that submission grants rights to the IETF Trust under the selected BCP 78 notice. Review the IETF Note Well and BCP 78/79, including relevant intellectual-property disclosures.
3. Review the Informational category and the relationship to existing OAuth, HTTP Message Signatures, JWS, COSE, SPIFFE, and transparency work with the appropriate IETF area/working-group contacts. Posting an Internet-Draft does not imply adoption or endorsement.
4. Check the current Datatracker submission window and current author guidance. The Datatracker validates the upload and requires author/submitter confirmation before posting.
5. After posting, replace draft-package links in announcements with the Datatracker document URL. Do not describe the draft as an RFC or as an adopted IETF standard.

Submission portal: https://datatracker.ietf.org/submit/
Author resources: https://authors.ietf.org/getting-started
IETF Note Well: https://www.ietf.org/about/note-well/
BCP 78 / IETF IPR policy: https://www.ietf.org/process/ipr/
