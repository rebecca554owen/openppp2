#pragma once

/**
 * @file Encoding.h
 * @brief Declares text encoding conversion helpers.
 */

#include <ppp/stdafx.h>

namespace ppp {
    namespace text {
        /**
         * @brief Conversion helpers preserve the existing platform-specific text encoding.
         * @note On Windows the legacy narrow/wide methods use native code-page helpers;
         *       other platforms use UTF-8 conversion with locale-dependent fallback.
         *       The encoding constants are used for file encoding identification.
         */
        class Encoding final {
        public:
            static constexpr int                            ASCII            = 0;
            static constexpr int                            UTF8             = 1;
            static constexpr int                            Unicode          = 2;
            static constexpr int                            BigEndianUnicode = 3;

        public:
            /**
             * @brief Converts a UTF-8 string to wide characters.
             * @param s Input UTF-8 text.
             * @return Wide string conversion result.
             */
            static std::wstring                             utf8_to_wstring(const std::string& s) noexcept;
            /**
             * @brief Converts wide text into UTF-8.
             * @param s Input wide string.
             * @return UTF-8 encoded string.
             */
            static std::string                              wstring_to_utf8(const std::wstring& s) noexcept;
            /**
             * @brief Converts ASCII text to wide characters.
             * @param s Input ASCII text.
             * @return Wide string conversion result.
             */
            static std::wstring                             ascii_to_wstring(const std::string& s) noexcept;
            /**
             * @brief Converts locale-dependent multibyte text to wide characters.
             * @param s Input text.
             * @return Wide string conversion result.
             */
            static std::wstring                             ascii_to_wstring2(const std::string& s) noexcept;
            /**
             * @brief Converts wide characters to locale-dependent multibyte text.
             * @param s Input wide string.
             * @return Converted narrow string.
             */
            static std::string                              wstring_to_ascii(const std::wstring& s) noexcept;
        };
    }
}
