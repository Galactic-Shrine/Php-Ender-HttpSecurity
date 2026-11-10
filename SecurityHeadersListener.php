<?php

declare(strict_types=1);

namespace GalacticShrine\Ender\Bridge\HttpSecurity;

use GalacticShrine\Ender\HttpKernel\Event\ResponseCreatedEvent;

/** Register on ResponseCreatedEvent to also cover kernel-produced 404/500 responses. */
final readonly class SecurityHeadersListener
{
    public function __construct(private SecurityHeadersMiddleware $Headers) {}

    public function __invoke(ResponseCreatedEvent $Event): void
    {
        $Event->Response = $this->Headers->Apply($Event->Response);
    }
}
