"""Connection coordinators (mirrors ``src/client/coordinators``)."""

from __future__ import annotations

from zapy._client.coordinators.ab_props import WaAbPropsCoordinator
from zapy._client.coordinators.broadcast_list import create_broadcast_list_coordinator
from zapy._client.coordinators.business import create_business_coordinator
from zapy._client.coordinators.email import create_email_coordinator
from zapy._client.coordinators.group import (
    WaGroupCoordinator,
    create_group_coordinator,
)
from zapy._client.coordinators.incoming_node import WaIncomingNodeCoordinator
from zapy._client.coordinators.message import WaMessageCoordinator
from zapy._client.coordinators.message_dispatch import (
    WaGroupHistoryAudience,
    WaMessageDispatchCoordinator,
    WaMessageDispatchOptions,
    resolve_outbound_stanza_shape,
    restrict_group_history_targets,
)
from zapy._client.coordinators.low_level import create_low_level_coordinator
from zapy._client.coordinators.newsletter import create_newsletter_coordinator
from zapy._client.coordinators.offline_resume import WaOfflineResumeCoordinator
from zapy._client.coordinators.presence import create_presence_coordinator
from zapy._client.coordinators.profile import create_profile_coordinator
from zapy._client.coordinators.retry import (
    WaParsedRetryRequest,
    WaRetryCoordinator,
    WaRetryCoordinatorOptions,
    WaRetryDecryptFailureContext,
    WaRetryOutboundMessageRecord,
    map_retry_reason_from_error,
    parse_retry_receipt_request,
    pick_retry_state_max,
)
from zapy._client.coordinators import (
    app_state_mutation as app_state_mutation,
    bot as bot,
    passive_tasks as passive_tasks,
    privacy as privacy,
    trusted_contact_token as trusted_contact_token,
)
from zapy._client.coordinators.status import create_status_coordinator
from zapy._client.coordinators.stream_control import create_stream_control_handler

__all__ = [
    "WaAbPropsCoordinator",
    "WaGroupCoordinator",
    "WaGroupHistoryAudience",
    "WaIncomingNodeCoordinator",
    "WaMessageCoordinator",
    "WaMessageDispatchCoordinator",
    "WaMessageDispatchOptions",
    "WaOfflineResumeCoordinator",
    "WaParsedRetryRequest",
    "WaRetryCoordinator",
    "WaRetryCoordinatorOptions",
    "WaRetryDecryptFailureContext",
    "WaRetryOutboundMessageRecord",
    "app_state_mutation",
    "bot",
    "create_broadcast_list_coordinator",
    "create_business_coordinator",
    "create_email_coordinator",
    "create_group_coordinator",
    "create_low_level_coordinator",
    "create_newsletter_coordinator",
    "create_presence_coordinator",
    "create_profile_coordinator",
    "create_status_coordinator",
    "create_stream_control_handler",
    "map_retry_reason_from_error",
    "parse_retry_receipt_request",
    "passive_tasks",
    "pick_retry_state_max",
    "privacy",
    "resolve_outbound_stanza_shape",
    "restrict_group_history_targets",
    "trusted_contact_token",
]
