/// MOD-APSEC-EVENTS — catalog of AppPlayer business audit events.
library appplayer_secure.events;

import 'package:appplayer_secure/appplayer_secure.dart';

// === Common (Pro/X/Custom) ===

class AppSignatureFailed extends AuditEvent {
  final String roleId;
  final String? cause;
  AppSignatureFailed({required this.roleId, this.cause});
  @override
  String get name => 'app_signature_failed';
  @override
  Map<String, Object?> get payload => {
    'role_id': roleId,
    if (cause != null) 'cause': cause,
  };
}

class AppConsentPrompt extends AuditEvent {
  final String utilityId;
  final String capability;
  final bool granted;
  final String scope; // 'oneShot' · 'session' · 'persistent'
  AppConsentPrompt({
    required this.utilityId,
    required this.capability,
    required this.granted,
    required this.scope,
  });
  @override
  String get name => 'app_consent_prompt';
  @override
  Map<String, Object?> get payload => {
    'utility_id': utilityId,
    'capability': capability,
    'granted': granted,
    'scope': scope,
  };
}

// === X only ===

class AppTierChanged extends AuditEvent {
  final String? memberId;
  final String from;
  final String to;
  AppTierChanged({this.memberId, required this.from, required this.to});
  @override
  String get name => 'app_tier_changed';
  @override
  Map<String, Object?> get payload => {
    if (memberId != null) 'member_id': memberId,
    'from': from,
    'to': to,
  };
}

class AppTierDenied extends AuditEvent {
  final String? memberId;
  final String contentId;
  final String required;
  final String have;
  AppTierDenied({
    this.memberId,
    required this.contentId,
    required this.required,
    required this.have,
  });
  @override
  String get name => 'app_tier_denied';
  @override
  Map<String, Object?> get payload => {
    if (memberId != null) 'member_id': memberId,
    'content_id': contentId,
    'required_tier': required,
    'have_tier': have,
  };
}

class AppMemberDeletionRequested extends AuditEvent {
  final String memberId;
  AppMemberDeletionRequested({required this.memberId});
  @override
  String get name => 'app_member_deletion_requested';
  @override
  Map<String, Object?> get payload => {'member_id': memberId};
}

// === Custom only ===

enum AuditOutcome { allowed, denied, pending }

class AppCustomCapability extends AuditEvent {
  final String buildId;
  final String contractId;
  final String capabilityId;
  final Map<String, Object?> args; // values already sanitized by the caller
  final AuditOutcome outcome;
  final String? reason;
  AppCustomCapability({
    required this.buildId,
    required this.contractId,
    required this.capabilityId,
    required this.args,
    required this.outcome,
    this.reason,
  });
  @override
  String get name => 'app_custom_capability';
  @override
  Map<String, Object?> get payload => {
    'build_id': buildId,
    'contract_id': contractId,
    'capability_id': capabilityId,
    'args': args,
    'outcome': outcome.name,
    if (reason != null) 'reason': reason,
  };
}

class AppLicenseIssued extends AuditEvent {
  final String licenseId;
  final String buildId;
  final String type; // perInstance · perCopy · site · annual · royalty · free
  AppLicenseIssued({
    required this.licenseId,
    required this.buildId,
    required this.type,
  });
  @override
  String get name => 'app_license_issued';
  @override
  Map<String, Object?> get payload => {
    'license_id': licenseId,
    'build_id': buildId,
    'type': type,
  };
}

class AppLicenseRevoked extends AuditEvent {
  final String licenseId;
  final String reason;
  AppLicenseRevoked({required this.licenseId, required this.reason});
  @override
  String get name => 'app_license_revoked';
  @override
  Map<String, Object?> get payload => {
    'license_id': licenseId,
    'reason': reason,
  };
}

class AppContractCreated extends AuditEvent {
  final String contractId;
  final String customerId;
  final String type;
  AppContractCreated({
    required this.contractId,
    required this.customerId,
    required this.type,
  });
  @override
  String get name => 'app_contract_created';
  @override
  Map<String, Object?> get payload => {
    'contract_id': contractId,
    'customer_id': customerId,
    'type': type,
  };
}

class AppOperatorAction extends AuditEvent {
  final String operatorId;
  final OperatorActionKind kind;
  final Map<String, Object?> details;
  AppOperatorAction({
    required this.operatorId,
    required this.kind,
    required this.details,
  });
  @override
  String get name => 'app_operator_action_${kind.name}';
  @override
  Map<String, Object?> get payload => {
    'operator_id': operatorId,
    'kind': kind.name,
    'details': details,
  };
}

enum OperatorActionKind {
  planCreate,
  planUpdate,
  planDelete,
  contentPublish,
  contentTierChange,
  memberTierChange,
  memberRefund,
  memberBan,
  brandingUpdate,
  codeIssued,
  codeRevoked,
}

class AppTicketCreated extends AuditEvent {
  final String ticketId;
  final String priority; // 'p1' · 'p2' · ...
  AppTicketCreated({required this.ticketId, required this.priority});
  @override
  String get name => 'app_ticket_created';
  @override
  Map<String, Object?> get payload => {
    'ticket_id': ticketId,
    'priority': priority,
  };
}

// === Register additional PIIGuard blocked keys ===

class AppPlayerEventPIIGuard {
  /// Called once during FACADE init.
  static void registerAll() {
    PIIGuard.registerBlocked({
      'member_email',
      'member_phone',
      'member_address',
      'member_birthdate',
      'contract_signed_value',
      'license_token',
      'iap_receipt',
      'admin_pin',
      'activation_key',
    });
  }
}
