/**
 * One fake for every port in src/contracts/ (design 7.1).
 * SHARED, frozen after M0 like the contracts.
 *
 * Port                -> fake
 * Catalog             -> FakeCatalog
 * UpstreamCaller      -> FakeUpstreamCaller
 * PolicyEngine        -> FakePolicyEngine
 * DefinitionHasher    -> FakeDefinitionHasher
 * PinStore            -> FakePinStore
 * Lockfile            -> FakeLockfile
 * SchemaValidator     -> FakeSchemaValidator
 * Redactor            -> FakeRedactor (RedactorFactory -> fakeRedactorFactory)
 * AuditWriter         -> FakeAuditWriter
 * CallPipeline        -> FakeCallPipeline
 * SqlParser           -> FakeSqlParser
 * PathInspector       -> FakePathInspector
 * Logger              -> FakeLogger
 * ConfirmStateSigner  -> FakeConfirmStateSigner
 * SessionApprovals    -> FakeSessionApprovals
 * ConfigLoader        -> FakeConfigLoader
 * CommandIo           -> fakeCommandIo()
 */
export * from './catalog.ts';
export * from './config.ts';
export * from './confirm.ts';
export * from './integrity.ts';
export * from './policy.ts';
export * from './redaction.ts';
export * from './runtime.ts';
export * from './upstream.ts';
