from django.shortcuts import render
from google_play_scraper import search, app as get_app, permissions as get_permissions

CATEGORY_RULES = {
    "COMMUNICATION": ["Microphone", "Camera", "Contacts", "SMS", "Storage", "Photos/Media/Files", "Wi-Fi connection information"],
    "SOCIAL": ["Microphone", "Camera", "Location", "Contacts", "Storage", "Photos/Media/Files"],
    "WEATHER": ["Location", "Wi-Fi connection information"],
    "PHOTOGRAPHY": ["Camera", "Storage", "Photos/Media/Files", "Location"],
    "FINANCE": ["Identity", "SMS", "Phone"],
    "MAPS_AND_NAVIGATION": ["Location", "Microphone", "Wi-Fi connection information"],
    "TOOLS": ["Wi-Fi connection information"],
    "PRODUCTIVITY": ["Storage", "Photos/Media/Files", "Camera", "Wi-Fi connection information"],
    "HEALTH_AND_FITNESS": ["Location", "Camera", "Storage"],
    "DEFAULT": ["Wi-Fi connection information"],
}

CATEGORY_RISK = {
    "Device & app history": ("HIGH", "Can see which apps you are running"),
    "Identity": ("HIGH", "Can access your personal account info"),
    "Contacts": ("HIGH", "Can read or modify your contacts"),
    "Location": ("HIGH", "Can track your location"),
    "SMS": ("HIGH", "Can read or send your SMS messages"),
    "Phone": ("HIGH", "Can read call log and phone identity"),
    "Microphone": ("HIGH", "Can record your audio"),
    "Camera": ("HIGH", "Can take photos and videos"),
    "Photos/Media/Files": ("MEDIUM", "Can read or delete your files"),
    "Storage": ("MEDIUM", "Can read or delete your storage"),
    "Wi-Fi connection information": ("LOW", "Can view your Wi-Fi connections"),
    "Device ID & call information": ("MEDIUM", "Can read your device identity"),
    "Other": ("LOW", "Miscellaneous device permissions"),
    "Uncategorized": ("LOW", "Other permissions"),
}

def analyze_permissions(perm_dict, category, app_title):
    category_upper = category.upper().replace(" ", "_").replace("&", "AND")
    expected = CATEGORY_RULES.get(category_upper, CATEGORY_RULES["DEFAULT"])

    necessary = []
    unnecessary = []
    risk_score = 0

    for group, details in perm_dict.items():
        risk_level, reason = CATEGORY_RISK.get(group, ("LOW", "Standard permission"))
        revoke_steps = f"Settings → Apps → {app_title} → Permissions → Deny"

        perm_data = {
            "label": group,
            "details": ", ".join(details),
            "risk": risk_level,
            "reason": reason,
            "revoke_steps": revoke_steps,
        }

        if group in expected:
            necessary.append(perm_data)
        else:
            unnecessary.append(perm_data)
            if risk_level == "HIGH":
                risk_score += 3
            elif risk_level == "MEDIUM":
                risk_score += 2
            else:
                risk_score += 1

    if risk_score >= 6:
        final_risk = "HIGH"
        recommendation = "Revoke unnecessary permissions immediately"
        risk_color = "high"
    elif risk_score >= 3:
        final_risk = "MEDIUM"
        recommendation = "Review and revoke suspicious permissions"
        risk_color = "medium"
    else:
        final_risk = "LOW"
        recommendation = "App looks safe to use"
        risk_color = "low"

    return {
        "necessary": necessary,
        "unnecessary": unnecessary,
        "risk_level": final_risk,
        "risk_color": risk_color,
        "risk_score": risk_score,
        "recommendation": recommendation,
        "unnecessary_count": len(unnecessary),
        "necessary_count": len(necessary),
        "total_count": len(necessary) + len(unnecessary),
    }

def index(request):
    context = {}

    if request.method == "POST":
        app_name = request.POST.get("app_name", "").strip()

        if app_name:
            try:
                search_results = search(app_name, n_hits=5, lang="en", country="us")

                if not search_results:
                    context["error"] = f"No app found for '{app_name}'."
                else:
                    valid_result = None
                    for result in search_results:
                        if result.get("appId"):
                            valid_result = result
                            break

                    if not valid_result:
                        context["error"] = "Could not find valid app. Try exact app name."
                    else:
                        app_id = valid_result["appId"]
                        app_data = get_app(app_id, lang="en", country="us")
                        perm_dict = get_permissions(app_id, lang="en") or {}

                        category = app_data.get("genre", "Tools")
                        icon = app_data.get("icon", "")
                        score = app_data.get("score", 0)
                        installs = app_data.get("installs", "Unknown")
                        developer = app_data.get("developer", "Unknown")
                        app_title = app_data.get("title", app_name)

                        analysis = analyze_permissions(perm_dict, category, app_title)

                        context = {
                            "app_name": app_title,
                            "category": category,
                            "icon": icon,
                            "score": round(score, 1) if score else "N/A",
                            "installs": installs,
                            "developer": developer,
                            "analysis": analysis,
                            "searched": True,
                        }

            except Exception as e:
                context["error"] = str(e)
                context["searched"] = True

        context["app_name_input"] = app_name

    return render(request, "analyzer/index.html", context)