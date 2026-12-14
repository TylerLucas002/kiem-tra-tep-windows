def zip_member_location(result, index):
    members = result.get("zip_members", [])
    if 0 < index <= len(members) and members[index - 1].get("android_apk"):
        apk_number = members[index - 1].get("apk_number")
        if apk_number is None:
            apk_number = sum(member.get("android_apk", False) for member in members[:index])
        return f"APK thứ {apk_number} trong ZIP"
    return f"Tệp thứ {index} trong ZIP"


def format_zip_member_detail(result, index, detail):
    if index:
        # Saved reports can still contain the original index across all archive entries.
        return detail.replace(f"Tệp thứ {index} trong ZIP", zip_member_location(result, index))
    return detail
