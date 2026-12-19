from unittest import TestCase

from scanners.android.dex_click import clicked_label, reset_message
from ai.llm_review import evidence_context, validate_review


class DexClickTests(TestCase):
    def test_reset_notice_must_name_the_button_linked_to_the_callback(self):
        trail = [{"event": "click", "view_id": 10, "dialog": True, "labels": {
            11: "Restore", 12: "The Restore button will clear its data.",
        }}]
        button = clicked_label(trail, {10: {11}}, False)
        self.assertEqual(button, "Restore")
        self.assertTrue(reset_message(trail, button, False))
        self.assertFalse(reset_message(trail, "Cancel", False))
        trail[0]["dialog"] = False
        self.assertFalse(reset_message(trail, button, False))

    def test_a_label_for_an_unrelated_view_cannot_name_the_trigger(self):
        trail = [{"event": "click", "view_id": 10, "labels": {21: "Restore"}}]
        self.assertIsNone(clicked_label(trail, {20: {21}}, False))

    def test_ai_explanation_uses_the_reset_evidence_instead_of_a_dex_count(self):
        context = evidence_context({
            "antivirus": {"status": "clear"}, "signature": None,
            "apk": {"status": "completed", "reset_from_button": True},
            "evidence": [
                {"id": "AV", "detail": "Bộ quét chưa thấy mã độc."},
                {"id": "ANDROID", "detail": "Đã đọc 7/7 tệp mã DEX."},
            ],
        })
        report = validate_review({
            "verdict": "no_signs", "malware_type": "unknown", "supporting_evidence": "ANDROID",
            "secondary_evidence": "none", "explanation": "Lượt kiểm tra đã đọc 7/7 tệp mã DEX.",
        }, context)
        self.assertNotIn("explanation", report)
        self.assertIn("bấm nút", report["assessment"])
        self.assertIn("đặt lại", report["assessment"])
