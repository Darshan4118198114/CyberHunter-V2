from cyberhunter.domain.enums import TelemetrySource
from cyberhunter.ingestion.contracts import TelemetryParser
from cyberhunter.ingestion.plugins.generic import GenericCsvParser, GenericJsonParser
from cyberhunter.ingestion.plugins.security import (
    DnsTelemetryParser,
    EndpointTelemetryParser,
    FirewallLogParser,
    LinuxAuthLogParser,
    SuricataParser,
    SysmonParser,
    WindowsEventLogParser,
    ZeekParser,
)


class ParserRegistry:
    def __init__(self) -> None:
        self._parsers: dict[TelemetrySource, TelemetryParser] = {}
        for parser in (
            SysmonParser(),
            ZeekParser(),
            SuricataParser(),
            WindowsEventLogParser(),
            LinuxAuthLogParser(),
            FirewallLogParser(),
            DnsTelemetryParser(),
            EndpointTelemetryParser(),
            GenericJsonParser(),
            GenericCsvParser(),
        ):
            self.register(parser)

    def register(self, parser: TelemetryParser) -> None:
        self._parsers[parser.source_type] = parser

    def get(self, source_type: TelemetrySource) -> TelemetryParser:
        return self._parsers[source_type]

    def list(self) -> list[TelemetryParser]:
        return list(self._parsers.values())


parser_registry = ParserRegistry()
