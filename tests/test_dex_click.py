from unittest import TestCase

from dex_click import clicked_label, reset_message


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
