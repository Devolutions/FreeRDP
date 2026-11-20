# FreeRDP: A Remote Desktop Protocol Implementation
# FreeRDP cmake build script
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

define_channel_client("rdpewa")

find_package(libcbor 0.10.2 REQUIRED MODULE)
find_package(libfido2 1.14.0 REQUIRED MODULE)

set(${MODULE_PREFIX}_SRCS rdpewa_main.c rdpewa_main.h rdpewa_cbor.c rdpewa_cbor.h rdpewa_fido.c rdpewa_fido.h)

set(${MODULE_PREFIX}_LIBS winpr freerdp ${LIBFIDO2_LIBRARY} ${LIBCBOR_LIBRARY})

if(APPLE)
	find_library(IOKIT_LIBRARY IOKit REQUIRED)
	find_library(COREFOUNDATION_LIBRARY CoreFoundation REQUIRED)
	list(APPEND ${MODULE_PREFIX}_LIBS ${IOKIT_LIBRARY} ${COREFOUNDATION_LIBRARY})
endif()

if(WIN32)
	list(APPEND ${MODULE_PREFIX}_LIBS setupapi hid)
endif()

add_channel_client_library(${MODULE_PREFIX} ${MODULE_NAME} ${CHANNEL_NAME} TRUE "DVCPluginEntry")
target_include_directories(${MODULE_NAME} PRIVATE .. ${LIBCBOR_INCLUDE_DIR} ${LIBFIDO2_INCLUDE_DIR})

if(BUILD_TESTING_INTERNAL)
  add_subdirectory(test)
endif()
