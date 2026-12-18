# Freogo
### A Decentralized Community Marketplace — Built for Resilience, Privacy and Freedom

**Freogo is an open, decentralized marketplace where people can publish, discover and exchange local offers without depending on a single platform or central server.**

Built around independent relay servers, cryptographic verification and local-first storage, Freogo is designed to remain useful even when network connectivity is unreliable.

No central marketplace owner. No single point of failure. No mandatory central database.

The network belongs to its participants.

---

## 🌍 Why Freogo?

Most online marketplaces depend on centralized infrastructure.

A single company controls the servers, the database, the rules, and ultimately access to the marketplace. If the platform goes offline, changes its policies, blocks an account or simply decides to discontinue its service, the community loses its shared space.

Freogo explores a different approach.

Instead of relying on one central service, it distributes data across independently operated relay servers. Users connect to the relays they choose, publish signed listings and synchronize relevant information directly through the network.

This architecture is particularly valuable in regions affected by unstable connectivity, infrastructure disruptions or limited access to centralized services.

**Freogo is built around a simple idea: local communities should be able to maintain their own communication and exchange infrastructure.**

## ✨ Core Principles

- **Decentralization** — independent relay operators maintain separate parts of the network.
- **Resilience** — multiple relays reduce dependence on any single server.
- **Local-first** — previously downloaded information remains available in the browser.
- **Privacy** — no central account system or mandatory global user database.
- **Cryptographic integrity** — listings are signed by their authors and independently verified.
- **Selective synchronization** — users download only listings matching their interests.
- **Operator protection** — relay operators can enforce their own content policies.
- **Open participation** — anyone can run a relay and contribute to the network.

---

## 🕸️ How the Network Works

Freogo uses a distributed relay architecture.

Each relay is an independent server that stores and distributes signed listings. Users can connect to multiple relays simultaneously.

Listings are replicated across two selected relays, helping to improve availability without requiring every server to store the entire network.

```mermaid
flowchart TB
    U1[User A] --> C1[Freogo Client]
    U2[User B] --> C2[Freogo Client]
    U3[User C] --> C3[Freogo Client]

    C1 <--> R1[Relay A]
    C1 <--> R2[Relay B]
    C2 <--> R2
    C2 <--> R3[Relay C]
    C3 <--> R1
    C3 <--> R3

    R1 --- R2
    R2 --- R3

    style R1 fill:#dceeff,stroke:#3984bd
    style R2 fill:#dceeff,stroke:#3984bd
    style R3 fill:#dceeff,stroke:#3984bd
```

Relays do not need to trust each other or share a central database.

The client independently verifies the authenticity of received listings.

### Independent Relay Operators

Anyone with a suitable web server can operate a Freogo relay.

Operators control their own infrastructure, storage limits, rate limits and content protection policies.

A relay is not required to accept every submission. It can reject content that violates its local rules or threatens the safety and sustainability of its infrastructure.

This independence is fundamental to the design.

---

## 🔍 Selective Synchronization

Downloading an entire marketplace is unnecessary.

Freogo supports selective synchronization based on user-defined filters.

Users can choose:

- Categories of interest.
- Cities and geographical regions.
- Search keywords.
- Relevant combinations of these filters.

Instead of downloading thousands of unrelated listings, the client requests only matching records from each relay.

```mermaid
flowchart TD
    A[User preferences] --> B[Categories]
    A --> C[Cities]
    A --> D[Search keywords]

    B --> E[Filter request]
    C --> E
    D --> E

    E --> F[Relay-side filtering]
    F --> G[Matching records only]
    G --> H[Client verification]
    H --> I[Local database]
```

This approach reduces network traffic, initial loading time and local storage requirements.

Each filter configuration has its own synchronization cursor, allowing independent incremental updates.

Previously downloaded listings remain available locally when switching between subscriptions.

The goal is to make large distributed marketplaces practical even on slow or unstable connections.

---

## 🔐 Cryptographic Security and Spam Protection

Freogo is designed so that relays and clients can independently verify submitted information.

### Signed Listings

Listings are cryptographically signed by their authors.

Clients verify signatures before accepting received records into their local database.

A relay cannot silently modify a signed listing without invalidating its signature.

### Proof of Work

Freogo uses a lightweight Hashcash-style proof-of-work mechanism to make automated mass submissions more expensive.

This helps discourage spam and abuse without requiring centralized user registration.

### Independent Verification

Relays perform their own validation before accepting submissions.

Clients independently verify the records they receive.

The relay is a distribution point, not an unquestionable authority.

---

## 🛡️ Relay Protection and Content Moderation

**A decentralized network must protect the people who operate it.**

Running a public relay should not mean accepting unlimited abuse, illegal content or unwanted material.

Freogo provides relay-side content protection mechanisms.

### Keyword-Based Submission Filtering

Relay operators can maintain their own lists of prohibited keywords and word stems.

Incoming submissions are checked against these lists before being stored.

Text normalization helps detect common attempts to bypass filters, including:
- Different letter cases.
- Unicode variations.
- Diacritic and invisible-character tricks.
- Some substitutions between visually similar Latin and Cyrillic characters.
- Punctuation inserted between letters.

### Transparent Rejection

When a relay rejects a submission, it returns a reason for the rejection.

The client displays this explanation to the user instead of silently ignoring the publication attempt.

This makes moderation more understandable and helps legitimate users correct accidental mistakes.

### Persistent Abuse Records

Relays maintain records of moderation incidents to prevent the same rejected content from repeatedly generating unnecessary processing and moderation events.

### Community Reporting

Freogo includes a reporting mechanism for published listings.

When a listing reaches the configured threshold of **30 reports**, the relay physically deletes the reported listing from its storage.

The intention is to protect relay operators from having to retain and distribute content that the community has identified as unacceptable.

Reported content is not kept as a permanent prohibited-content archive.

This is a deliberate design priority: protecting the people and infrastructure that sustain the network matters.

Relay operators retain control over their own moderation policies.

**Important:** Reporting thresholds are not a substitute for careful moderation. Operators should monitor coordinated reporting abuse and configure their relay policies responsibly.

---

## 📦 Local-First Architecture

Freogo is designed to make efficient use of the user's device.

Previously synchronized listings are stored locally using IndexedDB.

Application settings and lightweight state are stored locally as well.

This provides several advantages:

- Previously loaded listings remain accessible offline.
- The application does not need to reload the entire marketplace on every visit.
- Synchronization can resume incrementally.
- Network interruptions do not erase the local collection.
- Users can browse cached information while waiting for connectivity to return.

The browser acts as a local participant in the network, not merely as a temporary display for remote data.

---

## 🖼️ Efficient Image Delivery

Images are handled separately from listing records.

Freogo uses compressed images identified by content hashes.

This provides:
- Reduced upload and download sizes.
- Content integrity verification.
- Deduplication opportunities.
- Independent image storage.
- Lazy loading.

Images are downloaded when they are actually needed for visible listings, rather than being transferred with every synchronization request.

This is particularly important for mobile connections and networks with limited bandwidth.

---

## 🔄 Incremental Synchronization

Freogo avoids repeatedly downloading the same data.

Each relay maintains a synchronization position for the client.

The client requests records newer than its last successfully processed position.

With independent cursors for different filter configurations, the application can maintain multiple subscriptions without repeatedly downloading unrelated records.

This makes synchronization more efficient as the network grows.

---

## 🌐 Designed for Unstable Networks

Freogo's architecture is especially relevant where internet access cannot always be taken for granted.

The system is designed around several practical principles:

1. Multiple independent relays provide alternative data sources.
2. Local storage preserves previously downloaded information.
3. Incremental synchronization reduces repeated traffic.
4. Selective filtering avoids unnecessary downloads.
5. Images are transferred separately and lazily.
6. Temporary connection failures do not require rebuilding the local database.

Freogo does not promise uninterrupted connectivity or guaranteed availability. Its purpose is to reduce dependence on any single network component and make interruptions less disruptive.

---

## 🧩 Technology

The current implementation uses lightweight web technologies:

| Component | Technology |
|---|---|
| Client application | HTML, CSS, JavaScript |
| Relay backend | PHP |
| Relay database | SQLite |
| Local storage | IndexedDB |
| Application settings | localStorage |
| Cryptographic integrity | SHA-256 and digital signatures |
| Anti-spam | Hashcash-style proof of work |
| Image storage | Content-addressed hashes |
| Synchronization | HTTP API with incremental cursors |

The lightweight stack makes the project relatively easy to deploy and maintain.

---

## 🚀 Getting Started

### Using Freogo

1. Open the Freogo client in a modern browser.
2. Configure one or more relay addresses.
3. Select the categories, locations and keywords you are interested in.
4. Synchronize matching listings.
5. Publish your own offers or browse existing ones.

### Running Your Own Relay

Freogo is designed to allow independent relay operation.

A typical deployment requires:

- A web server with PHP support.
- SQLite support in PHP.
- A writable directory for persistent data, preferably outside the public web root.
- HTTPS.
- The relay PHP script.
- A configured content blocklist.

Relay operators should review the configuration, storage limits, proxy settings, rate limits and moderation policies before exposing a relay publicly.

Running an independent relay means accepting responsibility for its availability, security, storage and moderation.

---

## 🤝 A Network Built by Its Participants

Freogo is not intended to replace one centralized marketplace with another.

Its purpose is to provide a framework in which independent people and communities can operate their own infrastructure and remain connected through shared protocols.

A small local relay can serve a neighborhood.

Several relays can serve a city.

A larger network can connect independent communities without requiring them to surrender control to a single platform.

Participation does not require operating a server. Users can simply connect to existing relays.

Those who have the resources and willingness can contribute by running their own.

---

## 🧭 Project Vision

The long-term vision is a resilient, community-operated marketplace infrastructure.

A network where:

- Local communities can publish and discover offers.
- Independent operators can maintain their own relays.
- Users choose what information they synchronize.
- No single organization controls the entire network.
- Content authenticity can be verified independently.
- Moderation protects both users and infrastructure.
- The system remains useful under imperfect network conditions.

We believe that useful digital infrastructure should be accessible, understandable and distributed.

**The internet is more resilient when its communities can build and maintain their own services.**

---

## ❤️ Help Build the Network

Freogo is an evolving open-source project.

You can contribute by:

- Testing the client.
- Running an independent relay.
- Reporting bugs.
- Improving documentation.
- Reviewing security and moderation mechanisms.
- Helping communities deploy and use the network.

Every independent relay makes the network less dependent on a single point of failure.

Every participant helps make decentralized infrastructure more useful.

**Freogo — A marketplace without a single center. Built for people, powered by independent communities.**
