#pragma once
#include <vector>
#include "Packet.h"
#include "Firewall.h"
#include "IDS.h"

class PacketSimulator {
private:
    Firewall* firewall;
    IDS* ids;
public:
    PacketSimulator(Firewall* fw, IDS* idsptr);
    std::string generateRandomIP();
    int generateRandomPort();
    std::string generateRandomProtocol();
    std::string generateRandomPayload();
    std::vector<Packet> generatePackets(int n);
    void runSimulation(int n);
};
