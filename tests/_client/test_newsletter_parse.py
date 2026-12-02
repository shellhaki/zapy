"""Port of ``src/client/newsletter/__tests__/parse.test.ts``."""

from __future__ import annotations

from zapy._client.newsletter.parse import (
    parse_admin_capabilities,
    parse_admin_info,
    parse_directory_search,
    parse_domains_previewable,
    parse_followers,
    parse_pending_invites,
    parse_poll_voters,
    parse_reaction_senders,
    parse_recommended,
    parse_similar,
)


def test_parse_admin_info_extracts_admin_count_and_profile() -> None:
    info = parse_admin_info(
        {
            "xwa2_newsletter_admin": {
                "admin_count": 3,
                "admin_profile": {
                    "id": "admin-1",
                    "name": "Admin Name",
                    "picture": {"id": "pic", "direct_path": "/p"},
                },
            }
        }
    )
    assert info.admin_count == 3
    assert info.admin_profile is not None
    assert info.admin_profile.id == "admin-1"
    assert info.admin_profile.name == "Admin Name"
    assert info.admin_profile.picture_id == "pic"
    assert info.admin_profile.picture_direct_path == "/p"

    empty = parse_admin_info({})
    assert empty.admin_profile is None


def test_parse_admin_capabilities_returns_set_of_strings() -> None:
    caps = parse_admin_capabilities(
        {
            "xwa2_newsletter_admin": {
                "capabilities": ["ADMIN_PROFILE", "INSIGHTS", "THREAD_MENU"]
            }
        }
    )
    assert len(caps) == 3
    assert "ADMIN_PROFILE" in caps
    assert len(parse_admin_capabilities({})) == 0


def test_parse_pending_invites_extracts_user_ids() -> None:
    invites = parse_pending_invites(
        {
            "xwa2_newsletter_admin": {
                "pending_admin_invites": [
                    {"user": {"id": "1@lid"}},
                    {"user": {"id": "2@lid"}},
                    {"user": None},
                ]
            }
        }
    )
    assert list(invites) == ["1@lid", "2@lid"]


def test_parse_followers_maps_edges_into_typed_followers() -> None:
    page = parse_followers(
        {
            "xwa2_newsletter_followers": {
                "followers": {
                    "edges": [
                        {
                            "role": "OWNER",
                            "follow_time": "1700000000",
                            "node": {
                                "id": "a@lid",
                                "display_name": "A",
                                "pn": "111@s.whatsapp.net",
                                "username_info": {"username": "aaa"},
                            },
                            "admin_profile": {
                                "id": "a",
                                "name": "A profile",
                                "picture": {"direct_path": "/a"},
                            },
                        },
                        {"role": "ADMIN", "node": {"id": "b@lid"}},
                    ]
                }
            }
        }
    )
    assert len(page.followers) == 2
    assert page.followers[0].id == "a@lid"
    assert page.followers[0].role == "OWNER"
    assert page.followers[0].username == "aaa"
    assert page.followers[0].admin_profile is not None
    assert page.followers[0].admin_profile.name == "A profile"
    assert page.followers[1].id == "b@lid"
    assert page.followers[1].role == "ADMIN"
    assert page.followers[1].admin_profile is None


def test_parse_directory_search_and_related_parsers_map_results() -> None:
    envelope = {
        "xwa2_newsletters_directory_search": {
            "result": [
                {
                    "id": "a@newsletter",
                    "state": {"type": "ACTIVE"},
                    "thread_metadata": {
                        "name": {"text": "A"},
                        "subscribers_count": "100",
                    },
                },
                {
                    "id": "b@newsletter",
                    "state": {"type": "GEOSUSPENDED"},
                    "thread_metadata": {"name": {"text": "B"}},
                },
            ],
            "page_info": {"hasNextPage": False},
        }
    }
    search = parse_directory_search(envelope)
    assert len(search.results) == 2
    assert search.results[0].name == "A"
    assert search.results[0].subscribers_count == 100
    assert search.results[1].state == "GEOSUSPENDED"
    assert search.page_info is not None
    assert search.page_info.has_next_page is False

    recommended = parse_recommended(
        {
            "xwa2_newsletters_recommended": {
                "result": [{"id": "r@newsletter", "state": {"type": "ACTIVE"}}]
            }
        }
    )
    assert len(recommended) == 1
    assert recommended[0].jid == "r@newsletter"

    similar = parse_similar(
        {"xwa2_newsletters_similar": {"result": [{"id": "s@newsletter"}]}}
    )
    assert len(similar) == 1


def test_parse_domains_previewable_builds_domain_map() -> None:
    mapping = parse_domains_previewable(
        {
            "xwa2_newsletter_message_integrity": {
                "url_previews": [
                    {"url_domain": "foo.com", "is_previewable": True},
                    {"url_domain": "bar.com", "is_previewable": False},
                ]
            }
        }
    )
    assert len(mapping) == 2
    assert mapping["foo.com"] is True
    assert mapping["bar.com"] is False


def test_parse_reaction_senders_maps_groups() -> None:
    reactions = parse_reaction_senders(
        {
            "xwa2_newsletters_reaction_sender_list": {
                "reactions": [
                    {
                        "reaction_code": "1f44d",
                        "sender_list": {
                            "edges": [
                                {
                                    "node": {
                                        "id": "u1@lid",
                                        "profile_pic_direct_path": "/p1",
                                    }
                                },
                                {"node": {"id": "u2@lid"}},
                                {"node": {}},
                            ]
                        },
                    }
                ]
            }
        }
    )
    assert len(reactions) == 1
    assert reactions[0].reaction_code == "1f44d"
    assert len(reactions[0].senders) == 2


def test_parse_poll_voters_returns_map_keyed_by_vote_hash() -> None:
    mapping = parse_poll_voters(
        {
            "voter_list": {
                "votes": [
                    {
                        "vote_hash": "AAAA",
                        "voter_list": {
                            "edges": [
                                {
                                    "node": {"id": "u1@lid"},
                                    "action_time": "1700000000000000",
                                }
                            ]
                        },
                    }
                ]
            }
        }
    )
    assert len(mapping) == 1
    voters = mapping["AAAA"]
    assert voters[0].id == "u1@lid"
    assert voters[0].time == 1_700_000_000
