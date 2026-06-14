#include <gtest/gtest.h>

#include "PiSubmarine/Security/Aead/Api/ErrorCode.h"
#include "PiSubmarine/Security/Aead/Openssl/Provider.h"

namespace PiSubmarine::Security::Aead::Openssl
{
    namespace
    {
        [[nodiscard]] Api::Key MakeKey()
        {
            Api::Key key;
            key.Value.resize(32);
            for (std::size_t index = 0; index < key.Value.size(); ++index)
            {
                key.Value[index] = static_cast<std::byte>(index);
            }

            return key;
        }

        [[nodiscard]] ::PiSubmarine::Security::Nonce::Api::Nonce MakeNonce()
        {
            ::PiSubmarine::Security::Nonce::Api::Nonce nonce;
            nonce.Value.resize(12);
            for (std::size_t index = 0; index < nonce.Value.size(); ++index)
            {
                nonce.Value[index] = static_cast<std::byte>(0xA0 + index);
            }

            return nonce;
        }
    }

    TEST(ProviderTest, SealRejectsInvalidKeySize)
    {
        Provider provider;

        const auto result = provider.Seal(
            Api::Key{.Value = {std::byte{0x01}}},
            MakeNonce(),
            Api::Plaintext{.Value = {std::byte{0x02}}},
            Api::AssociatedData{});

        ASSERT_FALSE(result.has_value());
        EXPECT_EQ(result.error().Cause, make_error_code(Api::ErrorCode::InvalidKey));
    }

    TEST(ProviderTest, SealRejectsInvalidNonceSize)
    {
        Provider provider;

        const auto result = provider.Seal(
            MakeKey(),
            ::PiSubmarine::Security::Nonce::Api::Nonce{.Value = {std::byte{0x01}}},
            Api::Plaintext{.Value = {std::byte{0x02}}},
            Api::AssociatedData{});

        ASSERT_FALSE(result.has_value());
        EXPECT_EQ(result.error().Cause, make_error_code(Api::ErrorCode::InvalidNonce));
    }

    TEST(ProviderTest, SealAndOpenRoundTrip)
    {
        Provider provider;
        const auto key = MakeKey();
        const auto nonce = MakeNonce();
        const Api::Plaintext plaintext{.Value = {std::byte{0x10}, std::byte{0x20}, std::byte{0x30}}};
        const Api::AssociatedData associatedData{.Value = {std::byte{0xAA}, std::byte{0xBB}}};

        const auto sealed = provider.Seal(key, nonce, plaintext, associatedData);

        ASSERT_TRUE(sealed.has_value());
        EXPECT_GT(sealed->Value.size(), plaintext.Value.size());

        const auto opened = provider.Open(key, nonce, *sealed, associatedData);

        ASSERT_TRUE(opened.has_value());
        EXPECT_EQ(*opened, plaintext);
    }

    TEST(ProviderTest, OpenRejectsShortCiphertext)
    {
        Provider provider;

        const auto result = provider.Open(
            MakeKey(),
            MakeNonce(),
            Api::Ciphertext{.Value = {std::byte{0x01}, std::byte{0x02}}},
            Api::AssociatedData{});

        ASSERT_FALSE(result.has_value());
        EXPECT_EQ(result.error().Cause, make_error_code(Api::ErrorCode::InvalidCiphertext));
    }

    TEST(ProviderTest, OpenDetectsAuthenticationFailure)
    {
        Provider provider;
        const auto key = MakeKey();
        const auto nonce = MakeNonce();

        auto sealed = provider.Seal(
            key,
            nonce,
            Api::Plaintext{.Value = {std::byte{0x10}, std::byte{0x20}}},
            Api::AssociatedData{.Value = {std::byte{0xAA}}});
        ASSERT_TRUE(sealed.has_value());

        sealed->Value[0] ^= std::byte{0x01};

        const auto opened = provider.Open(
            key,
            nonce,
            *sealed,
            Api::AssociatedData{.Value = {std::byte{0xAA}}});

        ASSERT_FALSE(opened.has_value());
        EXPECT_EQ(opened.error().Cause, make_error_code(Api::ErrorCode::AuthenticationFailed));
    }
}
