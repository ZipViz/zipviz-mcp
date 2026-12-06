import Foundation
import SignerContracts
import SignerHostCore

public enum CoreScenarios {
    public static func run() async throws -> Int {
        var count = try await registrationAuthorizationLifetimeAssertions()
        count += try await creationRecoveryAssertions()
        count += try await registrationAssertions()
        count += try await tombstoneAssertions()
        count += try await boundaryAssertions()
        func check(_ condition: Bool, _ label: String) throws {
            guard condition else { throw NSError(domain: "Core assertion: " + label, code: 1) }; count += 1
        }
        let alpha = AgentSubject(platformId: "buzz", platformOwnerRef: "owner", platformAgentRef: "alpha")
        let beta = AgentSubject(platformId: "buzz", platformOwnerRef: "owner", platformAgentRef: "beta")
        let clock = FakeClock(), owner = FakeOwner(), signer = FakeSigner(), registry = FakeRegistry(), hasher = FakeHasher()
        let alphaLink = AgentLink(subject: alpha, domain: "alpha.example.viz", publicKey: String(repeating: "a", count: 64), credentialRef: "alpha-credential", revision: 1)
        let betaLink = AgentLink(subject: beta, domain: "beta.example.viz", publicKey: String(repeating: "b", count: 64), credentialRef: "beta-credential", revision: 1)
        registry.identities[alphaLink.domain] = RegistryIdentity(domain: alphaLink.domain, publicKey: alphaLink.publicKey)
        registry.identities[betaLink.domain] = RegistryIdentity(domain: betaLink.domain, publicKey: betaLink.publicKey)
        let initial = ProtectedStateDocument(revision: 1, links: [alphaLink,betaLink], bindingRevisions: [BindingRevision(subject: alpha,revision: 1),BindingRevision(subject: beta,revision: 1)], credentials: [CredentialDescriptor(credentialRef: alphaLink.credentialRef,publicKey: alphaLink.publicKey),CredentialDescriptor(credentialRef: betaLink.credentialRef,publicKey: betaLink.publicKey)])
        let store = FakeStore(initial), session = HostSession()
        let host = NativeSignerHost(store: store,owner: owner,registry: registry,signer: signer,hasher: hasher,clock: {clock.now},session: session)
        let timestamp = "2026-12-05T07:00:00.000Z", message = "exact\n\u{202E}message"
        func request(_ op: String, _ subject: AgentSubject = alpha, _ extra: [String:Any] = [:]) throws -> Data {
            var body: [String:Any] = ["protocol":1,"id":UUID().uuidString,"op":op,"subject":["platformId":subject.platformId,"platformOwnerRef":subject.platformOwnerRef,"platformAgentRef":subject.platformAgentRef]]
            extra.forEach {body[$0.key] = $0.value};return try JSONSerialization.data(withJSONObject: body)
        }
        func object(_ data: Data) throws -> [String:Any] {try validateSignerResponse(data);return try JSONSerialization.jsonObject(with:data) as! [String:Any]}
        func error(_ data: Data) throws -> String? {(try object(data)["error"] as? [String:Any])?["code"] as? String}
        func prepare(_ subject: AgentSubject = alpha) async throws -> [String:Any] {
            let result = try object(await host.handle(request("prepare-message",subject,["message":message,"timestamp":timestamp])))
            guard let ready = result["result"] as? [String:Any] else {throw NSError(domain:"prepare failed",code:1)};return ready
        }
        let ready = try await prepare(), pendingID = ready["pendingId"] as! String
        try check(signer.calls.isEmpty,"no seed before commit")
        try check(owner.reviews.count == 1 && owner.reviews[0].message == message,"full exact owner review")
        try check(owner.reviews[0].visibleMessage.contains("<U+202E>"),"visible controls")
        let persisted = try JSONEncoder().encode(store.document!)
        try check(!String(decoding:persisted,as:UTF8.self).contains("exact"),"ledger stores digest instead of full payload")
        try check(try error(await host.handle(request("commit-message",beta,["pendingId":pendingID]))) == "E_CALLER_INELIGIBLE","cross-agent commit denied")
        let otherHost = NativeSignerHost(store:store,owner:owner,registry:registry,signer:signer,hasher:hasher,clock:{clock.now})
        try check(try error(await otherHost.handle(request("commit-message",alpha,["pendingId":pendingID]))) == "E_CALLER_INELIGIBLE","different process session denied")
        let signed = try object(await host.handle(request("commit-message",alpha,["pendingId":pendingID])))
        try check((signed["result"] as? [String:Any])?["viz_domain"] as? String == alphaLink.domain,"linked identity receipt")
        try check(signer.calls.count == 1 && signer.calls[0].2 == canonicalMessageV1(from:alphaLink.domain,message:message,timestamp:timestamp),"one reused canonical signing implementation")
        try check(try error(await host.handle(request("commit-message",alpha,["pendingId":pendingID]))) != nil,"one-use receipt")
        try check(signer.calls.count == 1,"replay never reaches seed provider")
        let cancelled = try await prepare(), cancelledID = cancelled["pendingId"] as! String
        _ = await host.handle(try request("cancel-message",alpha,["pendingId":cancelledID]))
        try check(try error(await host.handle(request("commit-message",alpha,["pendingId":cancelledID]))) != nil,"cancelled operation unusable")
        for extra in [["purpose":"join-v1"],["approved":true],["key_path":"/forbidden"]] as [[String:Any]] {
            var fields: [String:Any] = ["message":message,"timestamp":timestamp];extra.forEach {fields[$0.key]=$0.value}
            try check(try error(await host.handle(request("prepare-message",alpha,fields))) == "E_PROTOCOL","unknown agent fields rejected")
        }
        try check(try error(await host.handle(request("join-v1",alpha))) == "E_PROTOCOL","owner plane absent from IPC")
        for stamp in ["2026-12-05T07:00:00Z","2026-02-30T07:00:00.000Z","2026-12-05T06:54:59.999Z"] {
            try check(try error(await host.handle(request("prepare-message",alpha,["message":message,"timestamp":stamp]))) == "E_PROTOCOL","timestamp refused before review")
        }
        let reviewsBefore = owner.reviews.count
        try check(try error(await host.handle(request("prepare-message",alpha,["message":String(repeating:"x",count:1048577),"timestamp":timestamp]))) == "E_PROTOCOL","oversized frame refused")
        try check(owner.reviews.count == reviewsBefore,"invalid request no review")
        store.conflictNext = true
        try check(try error(await host.handle(request("prepare-message",alpha,["message":message,"timestamp":timestamp]))) == "E_BINDING_CHANGED","reservation conflict no retry")
        try check(owner.reviews.count == reviewsBefore,"CAS fails before authentication")
        owner.deny = true
        try check(try error(await host.handle(request("prepare-message",alpha,["message":message,"timestamp":timestamp]))) == "E_OWNER_DENIED","denial never creates capability")
        owner.deny = false
        let expires = try await prepare(), expiresID = expires["pendingId"] as! String
        clock.now += 60000
        try check(try error(await host.handle(request("commit-message",alpha,["pendingId":expiresID]))) == "E_TIMEOUT","native expiry rechecked")
        clock.now -= 60000
        let changed = try await prepare(), changedID = changed["pendingId"] as! String
        registry.identities[alphaLink.domain] = RegistryIdentity(domain:alphaLink.domain,publicKey:betaLink.publicKey)
        try check(try error(await host.handle(request("commit-message",alpha,["pendingId":changedID]))) == "E_BINDING_CHANGED","registry key checked before seed access")
        registry.identities[alphaLink.domain] = RegistryIdentity(domain:alphaLink.domain,publicKey:alphaLink.publicKey)
        try check(signer.calls.count == 1,"failures never retrieve seed")
        let conflict = try await prepare(), conflictID = conflict["pendingId"] as! String
        store.conflictNext = true
        try check(try error(await host.handle(request("commit-message",alpha,["pendingId":conflictID]))) == "E_BINDING_CHANGED","commit CAS conflict does not sign")
        _ = await host.handle(try request("cancel-message",alpha,["pendingId":conflictID]))
        let failed = try await prepare(), failedID = failed["pendingId"] as! String
        signer.fail = true
        let failedOutput = await host.handle(try request("commit-message",alpha,["pendingId":failedID]))
        try check(try error(failedOutput) == "E_SIGNER_UNAVAILABLE" && !String(decoding:failedOutput,as:UTF8.self).contains("private"),"provider errors sanitized")
        let callsAfterUnknown = signer.calls.count
        try check(store.document!.pending.contains { $0.id == failedID && $0.phase == .committing },"unknown commit durably retained")
        let unknownReplay = await host.handle(try request("commit-message",alpha,["pendingId":failedID]))
        try check(try error(unknownReplay) == "E_SIGNER_UNAVAILABLE","unknown outcome never classified as cancellation")
        try check(signer.calls.count == callsAfterUnknown,"unknown commit never retried")
        signer.fail = false
        let credentials = FakeCredentials();credentials.descriptors=initial.credentials
        let coordinator = NativeOwnerCoordinator(store:store,owner:owner,registry:registry,ownerRegistry:registry,credentials:credentials,hasher:hasher,clock:{clock.now})
        let messageRecoveries=try await coordinator.pendingMessageRecoveries()
        try check(messageRecoveries.count==1 && messageRecoveries[0].id==failedID && messageRecoveries[0].phase == .committing,"owner selector can find uncertain signatures")
        let recoveryText=String(decoding:try JSONEncoder().encode(messageRecoveries),as:UTF8.self)
        try check(!recoveryText.contains("alpha-credential") && !recoveryText.contains("exact"),"recovery descriptors contain no payload or credential handle")
        try await coordinator.recoverInterrupted(operationID:failedID,subject:alpha)
        try check(!store.document!.pending.contains {$0.id==failedID},"fresh owner recovery clears uncertain commit without retry")
        try check(owner.reviews.last?.operation == .recover,"unknown recovery needs fresh native auth")
        let mutateReviews = owner.reviews.count
        _ = try await coordinator.mutate(OwnerMutationRequest(operation:.unlink,subject:beta,proposed:nil,expectedRevision:1))
        try check(owner.reviews.count == mutateReviews+1,"unlink fresh native owner auth")
        try check(store.document!.bindingRevisions.first {$0.subject==beta}!.revision==2,"unlink preserves revision tombstone")
        _ = try await coordinator.mutate(OwnerMutationRequest(operation:.link,subject:beta,proposed:betaLink,expectedRevision:nil))
        try check(store.document!.links.first {$0.subject==beta}!.revision==3,"relink never reuses old binding revision")
        let freshStore=FakeStore(),freshOwner=FakeOwner(),freshCredentials=FakeCredentials()
        let freshCoordinator=NativeOwnerCoordinator(store:freshStore,owner:freshOwner,registry:registry,ownerRegistry:registry,credentials:freshCredentials,hasher:hasher,clock:{clock.now})
        freshCredentials.descriptors=[initial.credentials[0]]
        do {try await freshCoordinator.initialize();throw NSError(domain:"orphan init permitted",code:1)} catch let failure as HostFailure {try check(failure == .unavailable,"orphan seeds block initialization")}
        freshCredentials.descriptors=[];try await freshCoordinator.initialize()
        try check(freshStore.document?.revision==1 && freshOwner.reviews.last?.operation == .initialize,"first setup requires auth")
        let created=try await freshCoordinator.createCredential(subject:alpha,domain:"new.example.viz")
        try check(freshStore.document!.credentials.contains(created) && freshCredentials.creations==1,"created credential recorded in protected ledger")
        try check(freshOwner.reviews.last?.operation == .createCredential,"create fresh review")
        let duplicate = Data("{\"protocol\":1,\"protocol\":1,\"id\":\"x\",\"op\":\"cancel-message\",\"subject\":{\"platformId\":\"buzz\",\"platformOwnerRef\":\"owner\",\"platformAgentRef\":\"alpha\"},\"pendingId\":\"pending_1234567890\"}".utf8)
        try check(try error(await host.handle(duplicate))=="E_PROTOCOL","duplicate JSON members refused")
        var framer=BoundedJSONLFramer(maxBytes:128)
        try check(try framer.append(Data("{\"id\":\"partial".utf8)).isEmpty,"partial frame buffered")
        try check(try framer.append(Data("\"}\n".utf8)).count==1,"newline completes one frame")
        do {_ = try framer.append(Data(repeating:0x61,count:129));throw NSError(domain:"unbounded frame",code:1)} catch let failure as HostFailure {try check(failure == .protocolViolation,"bounded unterminated frame")}
        return count
    }
    public static func tombstoneAssertions() async throws -> Int {
        var checks=0
        let subject=AgentSubject(platformId:"buzz",platformOwnerRef:"owner",platformAgentRef:"aba-agent")
        let proposed=AgentLink(subject:subject,domain:"aba.example.viz",publicKey:String(repeating:"a",count:64),credentialRef:"existing-credential",revision:1)
        for operation in [OwnerOperation.link,.createCredential,.recover] {
            let descriptor=CredentialDescriptor(credentialRef:proposed.credentialRef,publicKey:proposed.publicKey)
            let store=FakeStore(ProtectedStateDocument(revision:1,credentials:[descriptor]))
            let owner=FakeOwner(),registry=FakeRegistry(),credentials=FakeCredentials(),clock=FakeClock()
            registry.identities[proposed.domain]=RegistryIdentity(domain:proposed.domain,publicKey:proposed.publicKey)
            credentials.descriptors=[descriptor]
            let coordinator=NativeOwnerCoordinator(store:store,owner:owner,registry:registry,ownerRegistry:registry,credentials:credentials,hasher:FakeHasher(),clock:{clock.now})
            let operationID=UUID().uuidString.lowercased()
            if operation == .recover {
                registry.registrationIdentity=RegistryIdentity(domain:proposed.domain,publicKey:proposed.publicKey)
                store.document!.ownerOperations=[ProtectedOwnerOperation(id:operationID,sessionID:HostSession().id,operation:.register,subject:subject,proposed:nil,previous:nil,expiresAt:clock.now+60000,credentialRef:proposed.credentialRef,
                    registrationDetails:OwnerRegistrationDetails(name:"aba",ownerEmail:"owner@example.com",runtime:"buzz"),registrationCredential:descriptor,assignedDomain:proposed.domain)]
            }
            owner.hook = {
                var changed=store.document!;changed.revision+=1
                changed.bindingRevisions=[BindingRevision(subject:subject,revision:2)]
                store.document=changed // models a completed concurrent Link + Unlink
            }
            do {
                switch operation {
                case .link: _ = try await coordinator.mutate(OwnerMutationRequest(operation:.link,subject:subject,proposed:proposed,expectedRevision:nil))
                case .createCredential: _ = try await coordinator.createCredential(subject:subject,domain:proposed.domain)
                case .recover: try await coordinator.recoverInterrupted(operationID:operationID,subject:subject)
                default: throw NSError(domain:"unsupported scenario",code:1)
                }
                throw NSError(domain:"Stale native authorization survived a binding tombstone change",code:1)
            } catch let failure as HostFailure {
                guard failure == .bindingChanged else { throw failure };checks+=1
            }
            guard store.document!.links.isEmpty,registry.completions==0,credentials.creations==0 else { throw NSError(domain:"Stale authorization reached side effects",code:1) };checks+=1
        }
        return checks
    }

    public static func boundaryAssertions() async throws -> Int {
        var checks=0
        func check(_ value: Bool,_ label: String) throws { guard value else { throw NSError(domain:"Core boundary: "+label,code:1) };checks+=1 }
        let alpha=AgentSubject(platformId:"buzz",platformOwnerRef:"owner",platformAgentRef:"alpha")
        let beta=AgentSubject(platformId:"buzz",platformOwnerRef:"owner",platformAgentRef:"beta")
        let a=AgentLink(subject:alpha,domain:"alpha.example.viz",publicKey:String(repeating:"a",count:64),credentialRef:"alpha-credential",revision:1)
        let b=AgentLink(subject:beta,domain:"beta.example.viz",publicKey:String(repeating:"b",count:64),credentialRef:"beta-credential",revision:1)
        func fresh() -> (store:FakeStore,owner:FakeOwner,signer:FakeSigner,registry:FakeRegistry,clock:FakeClock,host:NativeSignerHost) {
            let state=ProtectedStateDocument(revision:1,links:[a,b],bindingRevisions:[BindingRevision(subject:alpha,revision:1),BindingRevision(subject:beta,revision:1)],credentials:[CredentialDescriptor(credentialRef:a.credentialRef,publicKey:a.publicKey),CredentialDescriptor(credentialRef:b.credentialRef,publicKey:b.publicKey)])
            let store=FakeStore(state),owner=FakeOwner(),signer=FakeSigner(),registry=FakeRegistry(),clock=FakeClock()
            registry.identities[a.domain]=RegistryIdentity(domain:a.domain,publicKey:a.publicKey)
            registry.identities[b.domain]=RegistryIdentity(domain:b.domain,publicKey:b.publicKey)
            let host=NativeSignerHost(store:store,owner:owner,registry:registry,signer:signer,hasher:FakeHasher(),clock:{clock.now})
            return (store,owner,signer,registry,clock,host)
        }
        func stamp(_ now:Int64) -> String { let f=ISO8601DateFormatter();f.formatOptions=[.withInternetDateTime,.withFractionalSeconds];return f.string(from:Date(timeIntervalSince1970:Double(now)/1000)) }
        func request(_ op:String,_ subject:AgentSubject,_ fields:[String:Any]=[:]) throws -> Data {
            var value:[String:Any]=["protocol":1,"id":UUID().uuidString,"op":op,"subject":["platformId":subject.platformId,"platformOwnerRef":subject.platformOwnerRef,"platformAgentRef":subject.platformAgentRef]]
            fields.forEach {value[$0.key]=$0.value};return try JSONSerialization.data(withJSONObject:value)
        }
        func object(_ data:Data) throws -> [String:Any] {try validateSignerResponse(data);return try JSONSerialization.jsonObject(with:data) as! [String:Any]}
        func code(_ data:Data) throws -> String? {(try object(data)["error"] as? [String:Any])?["code"] as? String}
        func prepare(_ f:(store:FakeStore,owner:FakeOwner,signer:FakeSigner,registry:FakeRegistry,clock:FakeClock,host:NativeSignerHost),_ subject:AgentSubject=alpha,_ message:String="message",_ timestamp:String?=nil) async throws -> [String:Any] {
            let reply=try object(await f.host.handle(request("prepare-message",subject,["message":message,"timestamp":timestamp ?? stamp(f.clock.now)])))
            guard let result=reply["result"] as? [String:Any] else {throw NSError(domain:"Core boundary: prepare",code:1)};return result
        }
        do {
            let f=fresh(),message="quotes \"slash/💚"
            let ready=try await prepare(f,alpha,message),id=ready["pendingId"] as! String
            _ = await f.host.handle(try request("commit-message",alpha,["pendingId":id]))
            let golden=Data(#"{"v":1,"from":"alpha.example.viz","message":"quotes \"slash/💚","timestamp":"2026-12-05T07:00:00.000Z"}"#.utf8)
            try check(f.signer.calls.count==1 && f.signer.calls[0].2==golden,"independent golden canonical bytes")
            let betaReady=try await prepare(f,beta)
            let reply=try object(await f.host.handle(request("commit-message",beta,["pendingId":betaReady["pendingId"]!])))
            try check((reply["result"] as? [String:Any])?["viz_domain"] as? String==b.domain && f.signer.calls.last?.0==b.credentialRef,"per-agent credential selection")
            try await f.host.closeSession()
            try check(try code(await f.host.handle(request("prepare-message",alpha,["message":"x","timestamp":stamp(f.clock.now)])))=="E_CANCELLED","closed session cannot revive")
        }
        do {
            let f=fresh()
            f.owner.hook = {
                var changed=f.store.document!
                changed.revision+=1;changed.links[0]=AgentLink(subject:alpha,domain:a.domain,publicKey:a.publicKey,credentialRef:a.credentialRef,revision:2)
                changed.bindingRevisions[0].revision=2;f.store.document=changed
            }
            let reply=await f.host.handle(try request("prepare-message",alpha,["message":"x","timestamp":stamp(f.clock.now)]))
            try check(try code(reply)=="E_BINDING_CHANGED" && f.signer.calls.isEmpty,"binding rechecked after owner wait")
            try check(f.store.document!.pending.isEmpty,"stale review capability removed")
        }
        do {
            let f=fresh(),ready=try await prepare(f)
            f.owner.tickets.last!.invalidate()
            try check(try code(await f.host.handle(request("commit-message",alpha,["pendingId":ready["pendingId"]!])))=="E_CANCELLED","cancelled native ticket refuses commit")
            try check(f.signer.calls.isEmpty && f.store.document!.pending.isEmpty,"cancelled ticket never reaches seed")
        }
        do {
            let f=fresh()
            for _ in 0..<8 { _ = try await prepare(f) }
            let reviews=f.owner.reviews.count
            try check(try code(await f.host.handle(request("prepare-message",alpha,["message":"ninth","timestamp":stamp(f.clock.now)])))=="E_PROTOCOL","global pending cap")
            try check(f.owner.reviews.count==reviews,"queue capacity checked before owner prompt")
            f.clock.now+=60000
            _ = try await prepare(f)
            try check(f.store.document!.pending.count==1,"expired pending swept")
            do {try f.owner.tickets[0].validate(f.owner.tickets[0].review);throw NSError(domain:"expired ticket retained",code:1)} catch let failure as HostFailure {try check(failure == .cancelled,"expired memory ticket invalidated")}
        }
        for edge:Int64 in [-300000,300000] {
            let f=fresh(),ready=try await prepare(f,alpha,"edge",stamp(f.clock.now+edge))
            try check(ready["state"] as? String=="ready","exact clock skew boundary")
            if edge<0 {
                f.clock.now+=1
                try check(try code(await f.host.handle(request("commit-message",alpha,["pendingId":ready["pendingId"]!])))=="E_TIMEOUT","commit freshness rechecked")
                try check(f.signer.calls.isEmpty,"freshness failure no seed")
            }
        }
        do {
            let f=fresh();f.store.document=nil
            try check(try code(await f.host.handle(request("prepare-message",alpha,["message":"x","timestamp":stamp(f.clock.now)])))=="E_SIGNER_UNAVAILABLE","missing ledger no fallback")
            try check(f.owner.reviews.isEmpty && f.signer.calls.isEmpty,"missing ledger no auth or seed")
        }
        do {
            let f=fresh();f.store.document!.revision=UInt64.max
            try check(try code(await f.host.handle(request("prepare-message",alpha,["message":"x","timestamp":stamp(f.clock.now)])))=="E_SIGNER_UNAVAILABLE","global revision overflow fails closed")
            try check(f.owner.reviews.isEmpty,"overflow never prompts")
        }
        do {
            let f=fresh(),ready=try await prepare(f),old=f.store.document!
            f.store.document=ProtectedStateDocument(revision:old.revision,links:old.links,bindingRevisions:old.bindingRevisions,pending:old.pending,credentials:old.credentials)
            try check(try code(await f.host.handle(request("commit-message",alpha,["pendingId":ready["pendingId"]!])))=="E_BINDING_CHANGED","ledger incarnation cannot reuse consent")
            try check(f.signer.calls.isEmpty,"incarnation mismatch no seed")
        }
        do {
            let store=FakeStore(),owner=FakeOwner(),registry=FakeRegistry(),credentials=FakeCredentials(),clock=FakeClock()
            let coordinator=NativeOwnerCoordinator(store:store,owner:owner,registry:registry,ownerRegistry:registry,credentials:credentials,hasher:FakeHasher(),clock:{clock.now})
            try await coordinator.initialize()
            _ = try await coordinator.createCredential(subject:alpha)
            try check(owner.reviews.last?.domain==nil && store.document!.links.isEmpty,"unbound credential needs no invented identity")
        }
        return checks
    }

    public static func registrationAuthorizationLifetimeAssertions() async throws -> Int {
        var checks = 0
        func check(_ value: Bool, _ label: String) throws {
            guard value else { throw NSError(domain: "Registration authorization lifetime: " + label, code: 1) }; checks += 1
        }
        let subject = AgentSubject(platformId: "buzz", platformOwnerRef: "owner", platformAgentRef: "existing-agent")
        let descriptor = CredentialDescriptor(credentialRef: "existing-credential", publicKey: String(repeating: "a", count: 64))
        let assigned = RegistryIdentity(domain: "allocated-0042.example.viz", publicKey: descriptor.publicKey)
        for expireStage in ["none", "proof", "association"] {
            let store = FakeStore(ProtectedStateDocument(revision: 1, credentials: [descriptor]))
            let owner = FakeOwner(), registry = FakeRegistry(), credentials = FakeCredentials(), clock = FakeClock()
            owner.now = { clock.now }
            credentials.descriptors = [descriptor]
            registry.registrationIdentity = assigned; registry.identities[assigned.domain] = assigned
            owner.hook = {
                if owner.reviews.last?.operation == .register { clock.now += expireStage == "proof" ? 60001 : 15000 }
                if owner.reviews.last?.operation == .link, expireStage == "association" { clock.now += 60001 }
            }
            registry.registrationProofHook = { ticket in
                guard let review = owner.reviews.first else { throw HostFailure.protocolViolation }
                try ticket.validate(review)
            }
            registry.registrationPollHook = {
                try check(owner.tickets.first?.invalidated == true, "proof ticket closes before browser polling")
                clock.now += 50000
            }
            let coordinator = NativeOwnerCoordinator(store: store, owner: owner, registry: registry, ownerRegistry: registry,
                credentials: credentials, hasher: FakeHasher(), clock: { clock.now })
            let request = OwnerMutationRequest(operation: .register, subject: subject, proposed: nil, expectedRevision: nil,
                registrationDetails: OwnerRegistrationDetails(name: "allocated", ownerEmail: "owner@example.com", runtime: "buzz"),
                registrationCredential: descriptor)
            do {
                let result = try await coordinator.mutate(request)
                try check(expireStage == "none" && result?.domain == assigned.domain, "only fresh association authorization commits")
            } catch let failure as HostFailure {
                if expireStage == "none" {
                    throw NSError(domain: "Registration authorization lifetime: expired phase-one proof cannot gate fresh phase-two consent", code: 1)
                }
                try check(failure == .ownerDenied, "expired private or association authorization remains refused")
            }
            if expireStage == "none" {
                try check(owner.reviews.count == 2 && (owner.reviews.last?.expiresAt ?? 0) > clock.now, "association gets a new deadline after more than sixty seconds")
                try check(store.document!.links.first?.domain == assigned.domain, "long browser approval still binds reviewed allocation")
            } else {
                try check(store.document!.links.isEmpty, "expired authorization never creates a binding")
                try check(registry.completions == (expireStage == "proof" ? 0 : 1), "expiry still gates proof submission")
            }
        }
        return checks
    }

    public static func registrationAssertions() async throws -> Int {
        var checks=0
        func check(_ value:Bool,_ label:String) throws {guard value else {throw NSError(domain:"Registration boundary: "+label,code:1)};checks+=1}
        let subject=AgentSubject(platformId:"buzz",platformOwnerRef:"owner",platformAgentRef:"existing-agent")
        let descriptor=CredentialDescriptor(credentialRef:"existing-credential",publicKey:String(repeating:"a",count:64))
        let assigned=RegistryIdentity(domain:"allocated-0042.example.viz",publicKey:descriptor.publicKey)
        let details=OwnerRegistrationDetails(name:"allocated",ownerEmail:"owner@example.com",runtime:"buzz")
        for denyAssociation in [false,true] {
            let store=FakeStore(ProtectedStateDocument(revision:1,bindingRevisions:[BindingRevision(subject:subject,revision:2)],credentials:[descriptor]))
            let owner=FakeOwner(),registry=FakeRegistry(),credentials=FakeCredentials(),clock=FakeClock()
            credentials.descriptors=[descriptor];registry.registrationIdentity=assigned;registry.identities[assigned.domain]=assigned
            let coordinator=NativeOwnerCoordinator(store:store,owner:owner,registry:registry,ownerRegistry:registry,credentials:credentials,hasher:FakeHasher(),clock:{clock.now})
            let request=OwnerMutationRequest(operation:.register,subject:subject,proposed:nil,expectedRevision:nil,registrationDetails:details,registrationCredential:descriptor)
            if denyAssociation {owner.hook = {if owner.reviews.last?.operation == .link {owner.deny=true}}}
            do {
                _ = try await coordinator.mutate(request)
                if denyAssociation {throw NSError(domain:"Registration association was not reviewed",code:1)}
            } catch let failure as HostFailure {
                if denyAssociation {
                    try check(failure == .ownerDenied,"fresh association denial")
                } else {throw NSError(domain:"Registration must accept a credential before the registry assigns a domain",code:1)}
            }
            try check(owner.reviews.count==2 && owner.reviews[0].operation == .register && owner.reviews[0].domain==nil,"initial review has no guessed identity")
            try check(owner.reviews[1].operation == .link && owner.reviews[1].domain==assigned.domain && owner.reviews[1].publicKey==descriptor.publicKey,"fresh review of actual allocated identity")
            try check(registry.completions==1 && credentials.creations==0,"one enrollment with existing credential")
            if denyAssociation {
                try check(store.document!.links.isEmpty && store.document!.ownerOperations.count==1,"denied association remains unlinked")
                let intent=store.document!.ownerOperations[0]
                try check(intent.registrationCredential==descriptor && intent.proposed==nil && intent.assignedDomain==assigned.domain && intent.registrationDetails==details,"actual allocation retained for recovery")
                owner.deny=false;owner.hook=nil
                try await coordinator.recoverInterrupted(operationID:intent.id,subject:subject)
                try check(registry.completions==1 && registry.recoveries==1,"recovery queries same operation without another proof")
                try check(owner.reviews.last?.operation == .link && owner.reviews.last?.domain==assigned.domain,"recovery reviews actual binding afresh")
            }
            try check(store.document!.links.first?.domain==assigned.domain && store.document!.links.first?.credentialRef==descriptor.credentialRef,"actual identity bound to existing agent")
            try check(store.document!.links.first?.revision==3 && store.document!.ownerOperations.isEmpty,"retained binding generation preserved")
        }
        return checks
    }

    public static func creationRecoveryAssertions() async throws -> Int {
        var checks=0
        func check(_ value:Bool,_ label:String) throws {guard value else {throw NSError(domain:"Creation recovery boundary: "+label,code:1)};checks+=1}
        let alpha=AgentSubject(platformId:"buzz",platformOwnerRef:"owner",platformAgentRef:"alpha")
        let beta=AgentSubject(platformId:"buzz",platformOwnerRef:"owner",platformAgentRef:"beta")
        let original=AgentLink(subject:alpha,domain:"existing.example.viz",publicKey:String(repeating:"a",count:64),credentialRef:"existing-credential",revision:1)
        let existing=CredentialDescriptor(credentialRef:original.credentialRef,publicKey:original.publicKey)
        func fresh() -> (store:FakeStore,owner:FakeOwner,registry:FakeRegistry,credentials:FakeCredentials,clock:FakeClock,coordinator:NativeOwnerCoordinator) {
            let store=FakeStore(ProtectedStateDocument(revision:1,links:[original],bindingRevisions:[BindingRevision(subject:alpha,revision:1)],credentials:[existing]))
            let owner=FakeOwner(),registry=FakeRegistry(),credentials=FakeCredentials(),clock=FakeClock()
            registry.identities[original.domain]=RegistryIdentity(domain:original.domain,publicKey:original.publicKey)
            credentials.descriptors=[existing];credentials.failCreation=true
            let coordinator=NativeOwnerCoordinator(store:store,owner:owner,registry:registry,ownerRegistry:registry,credentials:credentials,hasher:FakeHasher(),clock:{clock.now})
            return(store,owner,registry,credentials,clock,coordinator)
        }
        func failedCreation(_ f:(store:FakeStore,owner:FakeOwner,registry:FakeRegistry,credentials:FakeCredentials,clock:FakeClock,coordinator:NativeOwnerCoordinator)) async throws -> ProtectedOwnerOperation {
            do {_ = try await f.coordinator.createCredential(subject:alpha);throw NSError(domain:"provider must fail before adding a key",code:1)}
            catch let failure as HostFailure {guard failure == .unavailable else {throw failure}}
            guard let intent=f.store.document!.ownerOperations.first, intent.operation == .createCredential else {throw NSError(domain:"missing durable creation intent",code:1)}
            return intent
        }
        do {
            let f=fresh(),intent=try await failedCreation(f),reviews=f.owner.reviews.count,reads=f.credentials.inventoryReads
            do {try await f.coordinator.abandonOwnerOperation(operationID:intent.id,subject:alpha)}
            catch {throw NSError(domain:"Credential creation without a key must be owner-abandonable",code:1)}
            try check(f.owner.reviews.count==reviews+1 && f.owner.reviews.last?.operation == .recover,"empty creation abandonment needs fresh owner auth")
            try check(f.credentials.inventoryReads==reads+2,"private inventory checked before and after owner wait")
            try check(f.store.document!.ownerOperations.isEmpty && f.store.document!.recoveries.last?.status=="no-key-observed","confirmed empty creation no longer blocks agent")
            try check(f.credentials.creations==1 && f.registry.completions==0,"abandon does not retry creation or proof")
            try check(f.store.document!.links==[original] && f.store.document!.credentials==[existing],"existing binding and key retained")

            // A different process may finish the old provider after both absence reads.
            // Its key must remain recoverable through native inventory and a new proof.
            let late=CredentialDescriptor(credentialRef:intent.id,publicKey:String(repeating:"c",count:64))
            let proposed=AgentLink(subject:beta,domain:"late.example.viz",publicKey:late.publicKey,credentialRef:late.credentialRef,revision:1)
            f.registry.identities[proposed.domain]=RegistryIdentity(domain:proposed.domain,publicKey:proposed.publicKey)
            let request=OwnerMutationRequest(operation:.link,subject:beta,proposed:proposed,expectedRevision:nil)
            let beforeCache=f.owner.reviews.count
            do {_ = try await f.coordinator.mutate(request);throw NSError(domain:"public cache authorized an unknown credential",code:1)}
            catch let failure as HostFailure {try check(failure == .protocolViolation,"public descriptor alone has no authority")}
            try check(f.owner.reviews.count==beforeCache && f.registry.completions==0,"unknown public descriptor causes no proof")
            f.credentials.descriptors.append(late)
            f.owner.deny=true
            do {_ = try await f.coordinator.mutate(request);throw NSError(domain:"orphan adoption skipped owner denial",code:1)}
            catch let failure as HostFailure {try check(failure == .ownerDenied,"orphan linking requires fresh owner consent")}
            try check(!f.store.document!.credentials.contains(late) && f.registry.completions==0,"denied orphan stays out of protected ledger")
            f.owner.deny=false
            f.owner.hook = {guard !f.store.document!.credentials.contains(late) else {throw NSError(domain:"credential adopted before native proof",code:1)}}
            do {_ = try await f.coordinator.mutate(request)}
            catch {throw NSError(domain:"Late private Keychain credential must remain owner-linkable",code:1)}
            try check(f.registry.completions==1 && f.credentials.creations==1,"late recovery proves ownership without creating or replacing a key")
            try check(f.store.document!.credentials.contains(late) && f.store.document!.links.first(where:{$0.subject==beta})?.credentialRef==late.credentialRef,"late key adopted only with final binding")
            try check(f.store.document!.links.first(where:{$0.subject==alpha})==original && f.credentials.descriptors.contains(late),"late key remains visible and existing agent unchanged")
        }
        do {
            let f=fresh(),intent=try await failedCreation(f)
            try await f.coordinator.abandonOwnerOperation(operationID:intent.id,subject:alpha)
            let late=CredentialDescriptor(credentialRef:intent.id,publicKey:String(repeating:"c",count:64))
            let allocated=RegistryIdentity(domain:"late-allocated-0042.example.viz",publicKey:late.publicKey)
            f.registry.registrationIdentity=allocated;f.registry.identities[allocated.domain]=allocated
            let request=OwnerMutationRequest(operation:.register,subject:beta,proposed:nil,expectedRevision:nil,
                registrationDetails:OwnerRegistrationDetails(name:"late-allocated",ownerEmail:"owner@example.com",runtime:"buzz"),registrationCredential:late)
            let reviews=f.owner.reviews.count
            do {_ = try await f.coordinator.mutate(request);throw NSError(domain:"public registration descriptor acquired authority",code:1)}
            catch let failure as HostFailure {try check(failure == .protocolViolation,"registration also rejects public-cache credentials")}
            try check(f.owner.reviews.count==reviews && f.registry.completions==0,"unknown registration descriptor does not enroll")
            f.credentials.descriptors.append(late)
            f.owner.hook = {guard !f.store.document!.credentials.contains(late) else {throw NSError(domain:"registration adopted credential before actual-domain consent",code:1)}}
            do {_ = try await f.coordinator.mutate(request)}
            catch {throw NSError(domain:"Late unregistered private credential must remain owner-registerable",code:1)}
            try check(f.registry.completions==1 && f.credentials.creations==1,"late enrollment uses the existing private key once")
            try check(f.owner.reviews.suffix(2).map(\.operation)==[.register,.link],"late enrollment retains two fresh native consents")
            try check(f.store.document!.credentials.contains(late) && f.store.document!.links.first(where:{$0.subject==beta})?.domain==allocated.domain,"late credential adopted with actual allocated binding only")
            try check(f.store.document!.links.first(where:{$0.subject==alpha})==original,"late enrollment does not replace the existing agent key")
        }
        for mode in ["present","before-read-error","arrives-during-review","after-read-error"] {
            let f=fresh(),intent=try await failedCreation(f),reviews=f.owner.reviews.count
            let orphan=CredentialDescriptor(credentialRef:intent.id,publicKey:String(repeating:"c",count:64))
            if mode=="present" {f.credentials.descriptors.append(orphan)}
            if mode=="before-read-error" {f.credentials.inventoryFailure=true}
            if mode=="arrives-during-review" {f.owner.hook = {f.credentials.descriptors.append(orphan)}}
            if mode=="after-read-error" {f.owner.hook = {f.credentials.inventoryFailure=true}}
            do {try await f.coordinator.abandonOwnerOperation(operationID:intent.id,subject:alpha);throw NSError(domain:"unsafe creation abandonment",code:1)}
            catch let failure as HostFailure {try check(failure == .unavailable || failure == .locked,"present or unreadable inventory refuses abandonment")}
            try check(f.store.document!.ownerOperations.contains(intent) && f.store.document!.links==[original],"uncertain or existing key retains recovery intent")
            try check(f.credentials.creations==1 && f.registry.completions==0,"refusal never retries private operation")
            if mode=="present" || mode=="before-read-error" {try check(f.owner.reviews.count==reviews,"presence checked before another prompt")}
            else {try check(f.owner.reviews.count==reviews+1,"post-auth inventory read is authoritative")}
        }
        return checks
    }

}
