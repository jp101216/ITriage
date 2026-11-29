;// SignDrop Guard's System event log messages (source "sdguard").
;// %1 is the driver's name; the strings sdguard.c writes start at %2.
;// The event ID Event Viewer shows is the MessageId: ITriage's
;// sec.signdrop-hunt reads 101 and 102.

MessageIdTypedef=NTSTATUS

SeverityNames=(Success=0x0:STATUS_SEVERITY_SUCCESS
               Informational=0x1:STATUS_SEVERITY_INFORMATIONAL
               Warning=0x2:STATUS_SEVERITY_WARNING
               Error=0x3:STATUS_SEVERITY_ERROR
              )

FacilityNames=(System=0x0
               SdGuard=0x7A1:FACILITY_SDGUARD
              )

LanguageNames=(English=0x409:MSG00409)

MessageId=100
Facility=SdGuard
Severity=Informational
SymbolicName=SDGUARD_STARTED
Language=English
SignDrop Guard started in %2 mode.
.

MessageId=101
Facility=SdGuard
Severity=Warning
SymbolicName=SDGUARD_AUDIT
Language=English
SignDrop Guard (audit mode) would have blocked a write to %3 by %4. Rule: %2.
.

MessageId=102
Facility=SdGuard
Severity=Error
SymbolicName=SDGUARD_BLOCKED
Language=English
SignDrop Guard blocked a write to %3 by %4. Rule: %2.
.

MessageId=103
Facility=SdGuard
Severity=Warning
SymbolicName=SDGUARD_STOPPED
Language=English
SignDrop Guard was unloaded (it was in %2 mode). Nothing is being blocked until it's loaded again.
.
