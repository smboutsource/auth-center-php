<?php

namespace Hokibgs\AuthCenter;

use Exception;

/**
 * The Auth Center could not be reached or did not answer with JSON.
 *
 * Errors the API reports itself (wrong password, wrong 2FA code, ...) are not
 * thrown: they come back as the response object with success = false.
 */
class AuthCenterException extends Exception
{
}
