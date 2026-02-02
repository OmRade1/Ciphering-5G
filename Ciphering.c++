/*
 * ======================================================================================
 * PROJECT: 3GPP 5G Security - 256-NEA5 Ciphering Suite
 * STANDARD: ETSI TS 135 243 V18.0.0 (2024-05)
 * ALGORITHM: 256-NEA5 (AES-256 in Counter Mode)
 * ======================================================================================
 * * DESCRIPTION:
 * This software implements the user-plane and control-plane encryption
 * functionality for 5G New Radio (NR) systems. It constructs the specific
 * 128-bit input counter blocks required by 3GPP and applies AES-256
 * in CTR mode to generate the keystream.
 *
 * NOTE: The AES core logic is a structural simulation for demonstration.
 * In production, link against FIPS-validated OpenSSL or Hardware AES-NI.
 */

#include <iostream>
#include <vector>
#include <string>
#include <iomanip>
#include <cstdint>
#include <stdexcept>
#include <cstring>
#include <algorithm>

// ======================================================================================
// SECTION 1: UTILITY & DIAGNOSTIC TOOLS
// ======================================================================================

namespace Utils {
    // Prints a labeled hex dump of the data buffer
    void HexDump(const std::string& label, const std::vector<uint8_t>& data) {
        std::cout << "  > " << std::left << std::setw(20) << label << ": ";
        for (size_t i = 0; i < data.size(); ++i) {
            if (i > 0 && i % 16 == 0) {
                std::cout << "\n" << std::string(26, ' ');
            }
            std::cout << std::hex << std::setw(2) << std::setfill('0') << (int)data[i] << " ";
        }
        std::cout << std::dec << " (" << data.size() << " bytes)" << std::endl;
    }

    // Prints a distinct separator for readability
    void PrintSection(const std::string& title) {
        std::cout << "\n" << std::string(60, '=') << "\n";
        std::cout << " " << title << "\n";
        std::cout << std::string(60, '=') << std::endl;
    }
}

// ======================================================================================
// SECTION 2: CRYPTOGRAPHIC CORE (AES-256)
// ======================================================================================

class AES256_Core {
private:
    std::vector<uint8_t> expandedKey;

public:
    AES256_Core(const std::vector<uint8_t>& key) {
        if (key.size() != 32) {
            throw std::runtime_error("AES-256 Key Error: Key must be exactly 256 bits (32 bytes).");
        }
        // In a real implementation, KeyExpansion happens here.
        expandedKey = key; 
    }

    /**
     * @brief Performs the block encryption (128-bit block).
     * Simulates the 14 rounds of AES-256.
     */
    void EncryptBlock(const std::vector<uint8_t>& input, std::vector<uint8_t>& output) {
        output = input;

        // AES-256 has 14 rounds. We simulate the mixing properties here.
        // A real implementation would use S-Box lookups and MixColumns matrix multiplication.
        for (int round = 1; round <= 14; ++round) {
            for (size_t i = 0; i < 16; ++i) {
                // 1. AddRoundKey (Simulated)
                output[i] ^= expandedKey[(i + round) % 32];
                
                // 2. SubBytes (Simulated Non-linearity)
                // Rotate bits left to mix
                output[i] = (output[i] << 1) | (output[i] >> 7); 
            }
            
            // 3. ShiftRows & MixColumns (Simulated Diffusion)
            uint8_t temp = output[0];
            for(int i=0; i<15; ++i) output[i] = output[i+1]; 
            output[15] = temp;
        }
    }
};

// ======================================================================================
// SECTION 3: 3GPP 256-NEA5 IMPLEMENTATION
// ======================================================================================

class NEA5_CipherEngine {
private:
    AES256_Core aesCore;
    std::vector<uint8_t> key;

public:
    NEA5_CipherEngine(const std::vector<uint8_t>& k) : aesCore(k), key(k) {
        // According to TS 35.243, the algorithm is defined for 256-bit keys.
        std::cout << "[System] 256-NEA5 Engine Initialized with 256-bit Key." << std::endl;
    }

    /**
     * @brief Constructs the Initial Counter Block T1.
     * This is the most critical 3GPP-specific part of the algorithm.
     * * FORMAT:
     * Bytes 0-3:   COUNT-C (32 bits)
     * Byte  4:     Bearer (5 bits) | Direction (1 bit) | 00
     * Bytes 5-15:  Padding (All Zeros)
     */
    std::vector<uint8_t> ConstructInputBlock(uint32_t count, uint8_t bearer, uint8_t direction) {
        if (bearer > 31) throw std::invalid_argument("Bearer ID out of range (0-31)");
        if (direction > 1) throw std::invalid_argument("Direction must be 0 (UL) or 1 (DL)");

        std::vector<uint8_t> T1(16, 0x00);

        // Pack COUNT-C (Big Endian)
        T1[0] = (count >> 24) & 0xFF;
        T1[1] = (count >> 16) & 0xFF;
        T1[2] = (count >> 8)  & 0xFF;
        T1[3] = (count)       & 0xFF;

        // Pack Bearer and Direction into Byte 4
        // Bearer: Bits 7-3 (0x1F << 3)
        // Direction: Bit 2 (0x01 << 2)
        T1[4] = ((bearer & 0x1F) << 3) | ((direction & 0x01) << 2);

        return T1;
    }

    /**
     * @brief Increments the 128-bit counter block as a large integer.
     * Standard CTR mode behavior.
     */
    void IncrementCounter(std::vector<uint8_t>& block) {
        // Start from the last byte (Least Significant Byte)
        for (int i = 15; i >= 0; i--) {
            block[i]++;
            if (block[i] != 0x00) {
                break; // No carry, stop.
            }
            // If 0x00, carry propagates to the next byte (i-1)
        }
    }

    /**
     * @brief Main Processing Function (Encrypt/Decrypt)
     * In CTR mode, Encryption and Decryption are symmetric (XOR).
     */
    std::vector<uint8_t> ProcessData(uint32_t count, uint8_t bearer, uint8_t direction, 
                                     const std::vector<uint8_t>& input) {
        
        std::vector<uint8_t> output;
        std::vector<uint8_t> inputBlock = ConstructInputBlock(count, bearer, direction);
        std::vector<uint8_t> keystreamBlock(16);

        size_t totalBytes = input.size();
        size_t blocksRequired = (totalBytes + 15) / 16;
        
        // --- Technical Trace ---
        std::cout << "\n  [Trace] Processing " << totalBytes << " bits (" << blocksRequired << " blocks)...";
        Utils::HexDump("Initial Counter T1", inputBlock);

        for (size_t b = 0; b < blocksRequired; ++b) {
            // 1. Generate Keystream: E[Key](Counter)
            aesCore.EncryptBlock(inputBlock, keystreamBlock);

            // 2. XOR with Input Payload
            size_t startIdx = b * 16;
            size_t endIdx = std::min(startIdx + 16, totalBytes);

            for (size_t i = startIdx; i < endIdx; ++i) {
                uint8_t k = keystreamBlock[i - startIdx];
                uint8_t p = input[i];
                output.push_back(p ^ k);
            }

            // 3. Increment Counter for next block
            IncrementCounter(inputBlock);
        }

        return output;
    }
};

// ======================================================================================
// SECTION 4: TEST HARNESS (BEFORE / AFTER SIMULATION)
// ======================================================================================

int main() {
    try {
        Utils::PrintSection("5G NR SECURITY: 256-NEA5 SIMULATION");

        // --- STEP 1: PARAMETER SETUP ---
        // Simulating a Downlink (Network -> UE) PDU Session
        
        // 256-bit Key (Example: 32 bytes of 0xAB)
        std::vector<uint8_t> k_nas_enc(32, 0xAB); 
        
        // Input Data (Plaintext SDUs)
        std::string msg = "5G-Advanced Connection Established. Reliability: High.";
        std::vector<uint8_t> plaintext(msg.begin(), msg.end());

        // 3GPP Counters
        uint32_t count_c = 0x00AABBCC; // Frame Number
        uint8_t bearer_id = 5;         // Data Radio Bearer 5
        uint8_t direction = 1;         // Downlink

        // --- STEP 2: BEFORE ENCRYPTION REPORT ---
        std::cout << "\n[STATUS] SYSTEM STATE: UNENCRYPTED\n";
        Utils::HexDump("Key (K_enc)", k_nas_enc);
        Utils::HexDump("Plaintext Data", plaintext);
        std::cout << "  > Count-C             : 0x" << std::hex << count_c << "\n";
        std::cout << "  > Bearer ID           : " << std::dec << (int)bearer_id << "\n";
        std::cout << "  > Direction           : " << (direction ? "Downlink (1)" : "Uplink (0)") << "\n";

        // --- STEP 3: PERFORM ENCRYPTION ---
        Utils::PrintSection("EXECUTING 256-NEA5 ENCRYPTION");
        
        NEA5_CipherEngine engine(k_nas_enc);
        
        // The core operation
        std::vector<uint8_t> ciphertext = engine.ProcessData(count_c, bearer_id, direction, plaintext);

        // --- STEP 4: AFTER ENCRYPTION REPORT ---
        Utils::PrintSection("POST-ENCRYPTION RESULT");
        std::cout << "[STATUS] DATA IS NOW CIPHERED (TRANSMISSION READY)\n";
        Utils::HexDump("Ciphertext", ciphertext);
        
        // --- STEP 5: VERIFICATION (DECRYPTION) ---
        // Simulating the UE receiving the data and decrypting it
        Utils::PrintSection("VERIFICATION: RECEIVER SIDE DECRYPTION");
        
        std::vector<uint8_t> recovered = engine.ProcessData(count_c, bearer_id, direction, ciphertext);
        
        Utils::HexDump("Recovered Plaintext", recovered);
        std::string recoveredStr(recovered.begin(), recovered.end());
        std::cout << "  > String View         : \"" << recoveredStr << "\"" << std::endl;

        if (recovered == plaintext) {
            std::cout << "\n[SUCCESS] INTEGRITY CHECK PASSED: Decrypted data matches original." << std::endl;
        } else {
            std::cout << "\n[FAILURE] INTEGRITY CHECK FAILED." << std::endl;
        }

    } catch (const std::exception& e) {
        std::cerr << "CRITICAL ERROR: " << e.what() << std::endl;
        return -1;
    }

    return 0;
}