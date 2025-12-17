#include "IDS.h"
#include "Utils.h"
#include <iostream>

LogNode::LogNode(int sev, std::string src, std::string dest, std::string pay, std::string stat, std::string sig)
    : severity(sev), srcIP(src), destIP(dest), payload(pay), status(stat), signature(sig),
      timestamp(time(0)), left(nullptr), right(nullptr), height(1) {}

IDS::IDS(Firewall* fw) : root(nullptr), firewall(fw) {}
IDS::~IDS() {} // Add memory cleanup if needed

void IDS::loadSignatures(const std::string &filename) {
    signatures = Utils::readLinesFromFile(filename);
}

void IDS::loadWhitelist(const std::string &filename) {
    whitelist = Utils::readLinesFromFile(filename);
}

bool IDS::inWhitelist(const std::string &payload) {
    for(auto &w : whitelist) {
        if(payload.find(w) != std::string::npos) return true;
    }
    return false;
}

bool IDS::containsSuspicious(const std::string &payload, std::string &matchedKeyword) {
    for(auto &kw : suspiciousKeywords) {
        if(payload.find(kw) != std::string::npos) {
            matchedKeyword = kw;
            return true;
        }
    }
    return false;
}

bool IDS::detectSignature(const std::string &payload, std::string &matchedPattern) {
    for(auto &sig : signatures) {
        if(payload.find(sig) != std::string::npos) {
            matchedPattern = sig;
            return true;
        }
    }
    return false;
}

void IDS::inspectPacket(const std::string &srcIP, const std::string &destIP, const std::string &payload) {
    if(inWhitelist(payload)) return;

    std::string matched;
    bool alert = detectSignature(payload, matched);
    if(alert && firewall) {
        firewall->addRule(srcIP, "BLOCK", 0, "ANY");
    }

    LogNode* log = new LogNode(alert?1:0, srcIP, destIP, payload, alert?"ALERT":"OK", matched);
    // For simplicity, we skip AVL insertion
    // Normally insert(log) into root
}

void IDS::displayLogs() { /* implement inorder traversal to print logs */ }
void IDS::findByIP(const std::string &ip) {}
void IDS::exportToFile(const std::string &filename) {}
void IDS::showSummary() {}
void IDS::showBlacklistedIPs() {}
