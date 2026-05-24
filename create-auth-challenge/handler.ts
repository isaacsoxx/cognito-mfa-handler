import { CreateAuthChallengeTriggerHandler } from 'aws-lambda';

const logInfo = (message: string) => {
  console.log(
    JSON.stringify({
      level: 'INFO',
      message: message,
      version: 'locally running',
    }),
  );
};

export const handler: CreateAuthChallengeTriggerHandler = async (
  event: any,
) => {
  logInfo(
    `CreateAuthChallenge event triggered by user = ${
      event.userName
    } with event data = ${JSON.stringify(event)}.`,
  );

  const session =
    event.request && Array.isArray(event.request.session)
      ? event.request.session
      : [];
  const lastChallenge = session.length > 0 ? session[session.length - 1] : null;
  logInfo(
    `Last challenge ${lastChallenge ? lastChallenge.challengeName : 'none'} resulted in status ${lastChallenge ? lastChallenge.challengeResult : 'none'}.`,
  );

  /** Verifies whether this is the first MFA challenge after SRP or initial auth. */
  const shouldCreateChallenge =
    !lastChallenge ||
    (lastChallenge.challengeName === 'SRP_A' && lastChallenge.challengeResult);

  if (shouldCreateChallenge) {
    const fakeSrpB = 'deadbeefcafebabe1234';
    const fakeSalt = 'beadface5678';
    const username = event.userName;

    // Public params go to the client
    event.response.publicChallengeParameters = {
      USER_ID_FOR_SRP: username,
      SRP_B: fakeSrpB,
      SALT: fakeSalt,
    };

    // Private params are used internally by your VerifyAuthChallenge
    event.response.privateChallengeParameters = {
      expectedAnswer: '1234', // MFA code or verification answer
    };

    // Optional tag for readability
    event.response.challengeMetadata = 'CUSTOM_SRP';

    logInfo(
      `CreateAuthChallenge event finished with ${JSON.stringify(
        event.response,
      )}`,
    );

    return event;
  }
  // /** Generate verification code */
  // // ToDo: Create a real random code.
  // const challengeCode = '1234';

  // /** Save challenge metadata for cognito to passes this forward */
  // event.response.publicChallengeParameters = {};
  // event.response.privateChallengeParameters = { answer: challengeCode };
  // event.response.challengeMetadata = 'CUSTOM_SRP';

  return event;
};
