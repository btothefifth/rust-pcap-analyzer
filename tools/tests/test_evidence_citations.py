"""Citation checks use declared reference membership, independent of claim truth."""

import unittest

from tools.evidence import citations
from tools.evidence.common import InvalidEvidence, canonical

FIELD = "1" * 64
SPAN = "2" * 64
OTHER = "3" * 64
BUNDLE = "4" * 64
URI = "evidence://" + FIELD


def reference(key=FIELD, kind="derived"):
    return {"schema": "pcap-evidence.evidence-ref.v1", "type": kind, "sha256": key}


def bundle():
    return {
        "schema": "pcap-evidence.transaction-evidence.v1",
        "bundle_sha256": BUNDLE,
        "references": [reference(), reference(SPAN, "span")],
    }


def claim(*refs):
    return {"text": "This register counts flying elephants.", "references": list(refs)}


def citation(start, text, *locations):
    return {
        "generatedResponsePart": {
            "textResponsePart": {"span": {"start": start, "end": start + len(text)}, "text": text}
        },
        "retrievedReferences": [
            {
                "location": location,
                "content": {"text": "Untrusted retrieved material"},
                "metadata": {"uri": URI, "sha256": FIELD},
            }
            for location in locations
        ],
    }


def response(text, *items):
    return {"output": {"text": text}, "citations": list(items)}


class CitationTests(unittest.TestCase):
    def test_fabricated_free_text_with_real_references_resolves(self):
        result = citations.resolve(bundle(), {"claims": [claim(FIELD, SPAN, FIELD)]})
        self.assertTrue(result["citations_resolved"])
        self.assertEqual(result["bundle_sha256"], BUNDLE)
        self.assertEqual(result["claims"][0]["references"], [FIELD, SPAN, FIELD])
        self.assertNotIn(b"verified", canonical(result))
        self.assertNotIn(b"elephants", canonical(result))

    def test_every_claim_and_every_reference_counts(self):
        self.assertFalse(citations.resolve(bundle(), {"claims": []})["citations_resolved"])
        mixed = {"claims": [claim(), claim(FIELD, OTHER), {"text": "Bare"}, claim("Z", None)]}
        result = citations.resolve(bundle(), mixed)
        self.assertFalse(result["citations_resolved"])
        rows = result["claims"]
        self.assertEqual(rows[0]["issues"], [{"reason": "uncited"}])
        self.assertEqual(rows[1]["issues"], [{"index": 1, "reason": "unknown_reference"}])
        self.assertEqual(rows[1]["references"], [FIELD])
        self.assertEqual(rows[2]["issues"], [{"reason": "uncited"}])
        self.assertEqual([e["reason"] for e in rows[3]["issues"]], ["invalid_reference"] * 2)
        with self.assertRaisesRegex(InvalidEvidence, "wrong bundle"):
            citations.resolve(bundle(), {"bundle_sha256": OTHER, "claims": [claim(FIELD)]})

    def test_bedrock_locations_inclusive_end_and_unicode(self):
        first = citation(0, "τ", {"type": "S3", "s3Location": {"uri": URI}})
        first["generatedResponsePart"]["textResponsePart"]["span"]["end"] = 0
        second = citation(1, "🌍", {"type": "WEB", "webLocation": {"url": URI}})
        summary = response("τ🌍!", first, second, citation(2, "!", {"uri": URI}))
        report = citations.resolve(bundle(), summary)
        self.assertTrue(report["citations_resolved"])
        self.assertEqual(report["claims"][0]["span"], {"start": 0, "end": 1})
        self.assertEqual(report["uncited_spans"], [])
        self.assertNotIn(b"Untrusted", canonical(report))

    def test_missing_prefix_interior_and_suffix_with_overlapping_out_of_order_citations(self):
        summary = response(
            "xABCDEyZ!",
            citation(7, "Z", {"uri": URI}),
            citation(3, "CDE", {"uri": URI}),
            citation(1, "ABC", {"uri": URI}),
            citation(6, "y"),
        )
        report = citations.resolve(bundle(), summary)
        self.assertFalse(report["citations_resolved"])
        self.assertEqual(report["claims"][3]["issues"], [{"reason": "uncited"}])
        self.assertEqual(
            report["uncited_spans"],
            [{"start": 0, "end": 1}, {"start": 6, "end": 7}, {"start": 8, "end": 9}],
        )
        uncited = citations.resolve(bundle(), {"output": {"text": "τ🌍"}})
        self.assertFalse(uncited["citations_resolved"])
        self.assertEqual(uncited["uncited_spans"], [{"start": 0, "end": 2}])

    def test_bad_locations_cannot_be_rescued_by_matching_content_or_metadata(self):
        for loc in [
            {"uri": "s3://unknown/" + FIELD},
            {"uri": "file:///capture"},
            {"uri": URI + "#ignored"},
            {"uri": FIELD},
            {"uri": URI, "s3Location": {"uri": "file:///other"}},
            {"uri": "evidence://" + "A" * 64},
            {"type": "S3", "s3Location": {"uri": "https://example.invalid/" + FIELD}},
            {},
        ]:
            with self.subTest(location=loc):
                item = citation(0, "X", {"uri": URI}, loc)
                result = citations.resolve(bundle(), response("X", item))
                self.assertFalse(result["citations_resolved"])
                self.assertEqual(
                    result["claims"][0]["issues"], [{"index": 1, "reason": "invalid_reference"}]
                )
                self.assertNotIn(b"file://", canonical(result))

    def test_bad_spans_are_errors_even_after_valid_claims(self):
        for start, end, text in [
            (1, 2, "X"),
            (1, 3, "B"),
            (-1, 1, "A"),
            (0, False, "A"),
            (False, 1, "A"),
            (1, 1, ""),
        ]:
            with self.subTest(start=start, end=end, text=text):
                item = citation(start, text, {"uri": URI})
                item["generatedResponsePart"]["textResponsePart"]["span"]["end"] = end
                summary = response("AB", citation(0, "A", {"uri": URI}), item)
                with self.assertRaises(InvalidEvidence):
                    citations.resolve(bundle(), summary)

    def test_invalid_bundle_and_mixed_shapes_fail_without_partial_results(self):
        for bad in [
            {"schema": "v2"},
            {"bundle_sha256": None},
            {"references": [reference(), reference()]},
            {"references": [reference("A" * 64)]},
            {"references": [reference(kind="unknown")]},
            {"references": [{**reference(), "schema": "v2"}]},
        ]:
            with self.subTest(bad=bad), self.assertRaises(InvalidEvidence):
                citations.resolve({**bundle(), **bad}, {"claims": [claim(FIELD)]})
        for malformed in [
            {"claims": [claim(FIELD)], "output": {"text": "Uncited"}},
            {"claims": [claim(FIELD), {"text": "X", "references": FIELD}]},
            {"claims": "X"},
            {"output": {}, "citations": []},
        ]:
            with self.subTest(malformed=malformed), self.assertRaises(InvalidEvidence):
                citations.resolve(bundle(), malformed)

    def test_aggregate_limits_include_duplicate_citations(self):
        half = [FIELD] * (citations.MAX_CITATIONS // 2)
        summary = {"claims": [claim(*half), claim(*half)]}
        self.assertTrue(citations.resolve(bundle(), summary)["citations_resolved"])
        summary["claims"].append(claim(FIELD))
        with self.assertRaisesRegex(InvalidEvidence, "limit_exceeded citations"):
            citations.resolve(bundle(), summary)
        many = [claim(FIELD)] * citations.MAX_CLAIMS
        self.assertTrue(citations.resolve(bundle(), {"claims": many})["citations_resolved"])
        with self.assertRaisesRegex(InvalidEvidence, "limit_exceeded claims"):
            citations.resolve(bundle(), {"claims": [*many, claim(FIELD)]})
        big = bundle()
        big["references"] = [reference(f"{i:064x}") for i in range(citations.MAX_REFERENCES)]
        self.assertTrue(citations.resolve(big, {"claims": [claim("0" * 64)]})["citations_resolved"])
        big["references"].append(reference())
        with self.assertRaisesRegex(InvalidEvidence, "limit_exceeded references_per_request"):
            citations.resolve(big, {"claims": [claim(FIELD)]})
        large = {"text": "x" * citations.MAX_TEXT_CHARS, "references": [FIELD]}
        self.assertTrue(citations.resolve(bundle(), {"claims": [large]})["citations_resolved"])
        with self.assertRaisesRegex(InvalidEvidence, "limit_exceeded text_characters"):
            citations.resolve(bundle(), {"claims": [large, claim(FIELD)]})
