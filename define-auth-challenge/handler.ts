import { DefineAuthChallengeTriggerHandler } from 'aws-lambda';

const logInfo = (message: string) => {
  console.log(
    JSON.stringify({
      level: 'INFO',
      message: message,
    }),
  );
};

export const handler: DefineAuthChallengeTriggerHandler = async (event) => {
  logInfo(
    `DefineAuthChallenge event triggered by user = ${
      event.userName
    } with event data = ${JSON.stringify(event)}.`,
  );

  /** Start verification of challenge status */
  const session = Array.isArray(event.request?.session)
    ? event.request.session
    : [];
  const lastChallenge =
    session.length > 0 ? session[session.length - 1] : undefined;
  logInfo(
    `Last challenge ${lastChallenge?.challengeName} resulted in status ${lastChallenge?.challengeResult}.`,
  );

  /** When there's no previous challenge, define a CUSTOM_CHALLENGE and continue with auth lifecycle. */
  if (!lastChallenge) {
    event.response.issueTokens = false;
    event.response.failAuthentication = false;
    event.response.challengeName = 'CUSTOM_CHALLENGE';
    return event;
  }

  /** When deicekey challenge succeeded, issue tokens and complete authentication. */
  if (
    lastChallenge.challengeName === 'CUSTOM_CHALLENGE' &&
    lastChallenge.challengeResult
  ) {
    event.response.issueTokens = true;
    event.response.failAuthentication = false;
    event.response.challengeName = undefined;

    return event;
  }

  if (
    lastChallenge.challengeName === 'SRP_A' &&
    lastChallenge.challengeResult
  ) {
    console.log('Detected srp signin with ', lastChallenge);
    event.response.issueTokens = false;
    event.response.failAuthentication = false;
    event.response.challengeName = 'CUSTOM_CHALLENGE';

    return event;
  }

  /** Challenge failed - fail authentication */
  event.response.issueTokens = false;
  event.response.failAuthentication = true;
  event.response.challengeName = undefined;

  return event;
};
